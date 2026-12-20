"""Offline comparison of an operator-supplied two-host case and the synthetic control."""

from hashlib import sha256
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from .adapters import decode_json
from .intake import SOURCES
from .pipeline import canonical, digest, read, reconstruct, write
from .review import _text, review
from .scoring import parse_truth, score


ROOT = Path(__file__).resolve().parents[2]
CONTROL = ROOT / "fixtures/demo/manifest.json"
CONTROL_TRUTH = ROOT / "validation/demo/actions.csv"
LIMITS = [
    "The supplier attests to observed activity on two distinct hosts and an independent diary. "
    "File hashes cannot establish physical separation, provenance or independence.",
    "The synthetic demo checks the workflow. Its scores remain separate from the supplied case.",
    "Collection windows describe acquisition. Recorded activity may predate collection. "
    "Unresolved findings are excluded from precision.",
]


def _alias(value):
    if (not isinstance(value, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,63}", value)
            or value.casefold() in {"localhost", "localhost6", "loopback"}):
        raise ValueError("Expected a non-loopback alias")
    return value


def _declarations(case, truth):
    """Examine the manifest and file identities only. Keep both diaries sealed."""
    if any(truth.samefile(path) for path in (case, CONTROL, CONTROL_TRUTH)) or case.samefile(CONTROL_TRUTH):
        raise ValueError("Diary and evidence paths must be separate from each other and the control")
    raw = case.read_bytes()
    doc = decode_json(raw.decode("utf-8-sig"))
    if (not isinstance(doc, dict) or doc.get("kind") != "local" or doc.get("evidence_mode") != "observed"
            or doc.get("distinct_hosts") is not True):
        raise ValueError("Expected an observed local case with distinct_hosts attested")
    hosts = doc.get("hosts")
    if not isinstance(hosts, dict) or set(hosts) != {"client", "server"}:
        raise ValueError("Declare the client and server hosts")
    for role in hosts.values():
        if (not isinstance(role, dict) or set(role) != {"alias", "time_zone"}
                or not isinstance(role["time_zone"], str)
                or not re.fullmatch(r"UTC|[+-](?:(?:0\d|1[0-3]):[0-5]\d|14:00)", role["time_zone"])):
            raise ValueError("Each host requires an alias and a time_zone of UTC or a signed HH:MM offset")
    client, server = (_alias(hosts[role]["alias"]) for role in ("client", "server"))
    if client.casefold() == server.casefold():
        raise ValueError("Client and server aliases must be distinct")
    diary = doc.get("diary")
    if (not isinstance(diary, dict) or set(diary) != {"independent", "recorder", "sha256"}
            or diary["independent"] is not True or not isinstance(diary["sha256"], str)
            or not re.fullmatch("[0-9a-f]{64}", diary["sha256"])):
        raise ValueError("Declare an independent diary, recorder and lowercase SHA-256")
    recorder = _alias(diary["recorder"])
    control = read(CONTROL)
    if doc.get("case_id") == control["case_id"]:
        raise ValueError("Field and control case identities overlap")
    if not isinstance(doc.get("evidence"), list) or not isinstance(doc.get("unavailable", []), list):
        raise ValueError("Expected evidence and unavailable source arrays")
    for item in doc["evidence"] + doc.get("unavailable", []):
        if not isinstance(item, dict) or item.get("host") not in (client, server):
            raise ValueError("Evidence and gaps must name a declared host")
    used = {e["sha256"] for e in control["evidence"]}
    if diary["sha256"] in used:
        raise ValueError("Diary overlaps the synthetic control evidence")
    used.add(diary["sha256"])
    for item in doc["evidence"]:
        if "collection_window" not in item or "clock_offset_ms" not in item:
            raise ValueError("Provide collection_window and clock_offset_ms for each input")
        collector = str(item.get("collector")).strip().casefold()
        if collector in {"loopback tcp accept log", "revenant demo"}:
            raise ValueError("Synthetic or loopback export is not a field observation")
        if collector == recorder.casefold():
            raise ValueError("The diary recorder must be independent of evidence collection")
        if not isinstance(item.get("path"), str):
            raise ValueError("Missing evidence path")
        path = (case.parent / item["path"]).resolve()
        if not path.is_relative_to(case.parent) or path.samefile(truth) or path.samefile(CONTROL_TRUTH):
            raise ValueError("Evidence path outside the case or overlapping a diary")
        checksum = str(item.get("sha256")).lower()
        if checksum in used:
            raise ValueError("Evidence, diaries and control inputs must not overlap")
        used.add(checksum)
    return sha256(raw).hexdigest(), hosts, diary


def _freeze(case, folder, mapping=None):
    full = reconstruct(case, folder / "full", launch_rule="intent-1", mapping=mapping)
    sources = sorted({item["source"] for item in full["evidence"]})
    variants = []
    for source in sources:
        path = folder / f"without-{source}"
        other = reconstruct(case, path, [source], launch_rule="intent-1", mapping=mapping)
        if other["input_id"] != full["input_id"] or other["config"] != {**full["config"], "omit": [source]}:
            raise ValueError("Field comparison inputs or rules changed during reconstruction")
        variants.append(path)
    return full, variants


def _gaps(meta):
    rows = meta["evidence"]
    gaps = list(meta["unavailable"])
    known = {(row["host"], row["source"]) for row in rows + gaps}
    for host in sorted({row["host"] for row in rows}):
        for source in sorted(SOURCES):
            if (host, source) not in known:
                gaps.append({"host": host, "source": source, "reason": "No export supplied"})
    for row in rows:
        if not row["accepted"] or row["rejected"]:
            gaps.append({"host": row["host"], "source": row["source"],
                         "reason": f"{row['evidence_id']} · {row['accepted']} accepted, {row['rejected']} rejected"})
    return gaps


def _evaluate(folder, truth, expected, meta, variants):
    result = score(folder / "full", truth, variants)
    if result["truth_sha256"] != expected:
        raise ValueError("Diary changed during scoring")
    audit = review(folder / "full", folder / "review.md", truth=truth)
    for path in variants:
        review(path, folder / f"{path.name}.md")
    metrics = {key: result[key] for key in ("total", "matched", "same_second", "precision",
                                            "recovery", "technique_coverage")}
    metrics.update({key: len(result[key]) for key in ("missed", "false_positives", "unresolved")})
    return {"case_id": meta["case_id"], "run_id": meta["run_id"], "kind": meta["kind"],
            "timing": result.get("timing", "point"), "metrics": metrics, "audit": audit,
            "comparisons": result["comparisons"], "gaps": _gaps(meta),
            "truth_sha256": expected, "input_id": meta["input_id"], "config_sha256": meta["config_sha256"],
            "timeline_sha256": meta["outputs"]["timeline.csv"], "findings_sha256": meta["outputs"]["findings.json"]}


def _comparison(report):
    lines = ["# Two-host file save study", "", *LIMITS, ""]
    for key, heading in (("field", "Supplied case"), ("control", "Synthetic control")):
        group = report[key]
        m = group["metrics"]
        lines += [f"## {heading} · {_text(group['case_id'])}", "",
                  f"[Review findings and citations]({key}/review.md) · {group['timing']} labels", ""]
        for role, host in group.get("hosts", {}).items():
            lines.append(f"- {role.title()} · {host['alias']} · {host['time_zone']}")
        lines += ["", "| Omitted | Matches / labels | Same second | False positives | Unresolved |",
                  "|---|---:|---:|---:|---:|"]
        for row in (m, *group["comparisons"]):
            exact = row["same_second"] if row["same_second"] is not None else "N/A"
            lines.append(f"| {row.get('omitted', 'None')} | {row['matched']}/{m['total']} | "
                         f"{exact} | {row['false_positives']} | {row['unresolved']} |")
        lines += ["", "### Evidence gaps", ""]
        lines.extend(f"- {_text(g['host'])} · {g['source']} · {_text(g['reason'])}" for g in group["gaps"])
        if not group["gaps"]:
            lines.append("No gaps recorded.")
        lines.append("")
    return "\n".join(lines)


def build(case: Path, truth: Path, out: Path, *, mapping=None):
    """Publish both populations atomically after reconstruction, evaluation and audit."""
    case, truth = case.resolve(), truth.resolve()
    if out.exists() or out.is_symlink():
        raise ValueError("Choose a fresh study output directory")
    expected, hosts, diary = _declarations(case, truth)
    client, server = hosts["client"]["alias"], hosts["server"]["alias"]
    out = out.resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".field-", dir=out.parent) as stage:
        root = Path(stage) / "study"
        field, control = root / "field", root / "control"
        meta, variants = _freeze(case, field, mapping)
        present = {(item["host"], item["source"]) for item in meta["evidence"] if item["accepted"]}
        if meta["input_id"] != expected or not {(client, "windows"), (server, "disk")} <= present:
            raise ValueError("Expected the declared case with client Windows and server disk observations")
        demo, reduced = _freeze(CONTROL, control)
        if any(demo["outputs"][name] != checksum
               for name, checksum in read(CONTROL.parent / "expected.json").items()):
            raise ValueError("Synthetic control differs from the published reconstruction")

        # No reference file is opened until both populations and all omissions are frozen.
        raw = truth.read_bytes()
        control_sha = digest(CONTROL_TRUTH)
        if sha256(raw).hexdigest() != diary["sha256"]:
            raise ValueError("Independent diary SHA-256 mismatch")
        if control_sha in {diary["sha256"], *(e["sha256"].lower() for e in meta["evidence"])}:
            raise ValueError("Field material overlaps the synthetic control diary")
        labels = parse_truth(raw)
        if not any((a["action"], a["host"], a["peer"]) == ("file_save", client, server) for a in labels):
            raise ValueError("Expected a file_save reference from the declared client to the server")
        if any(a["host"] not in (client, server) or a["peer"] not in ("", client, server) for a in labels):
            raise ValueError("Reference actions must name the declared hosts")
        supplied = _evaluate(field, truth, diary["sha256"], meta, variants)
        supplied.update(hosts=hosts, diary=diary)
        report = {"field": supplied, "control": _evaluate(control, CONTROL_TRUTH, control_sha, demo, reduced),
                  "limitations": LIMITS}
        write(root / "results.json", canonical(report) + "\n")
        write(root / "comparison.md", _comparison(report))
        root.rename(out)
    return report
