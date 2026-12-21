"""Assemble complete runs in isolation and publish only after validation."""

import hashlib
import json
import platform
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

import duckdb

from . import __version__, annotations, episodes, intent, launches, transitions
from .correlation import RULE_VERSION, WINDOW_SECONDS, correlate
from .intake import custody_entries, load_case
from .store import build_db, canonical, csv_text

OUTPUTS = ("case.duckdb", "events.parquet", "findings.json", "timeline.csv", "summary.md",
           "custody.jsonl", "rejections.jsonl")
MANIFEST = "run-manifest.json"
LAUNCH_RULES = {module.RULE_VERSION: module for module in (launches, intent, episodes)}


def write(path: Path, text: str):
    with path.open("x", encoding="utf-8", newline="\n") as file:
        file.write(text)


def digest(path: Path) -> str:
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def fingerprint(value) -> str:
    return hashlib.sha256(canonical(value).encode("utf-8")).hexdigest()


def read(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def channel_check(root: Path, meta: dict):
    path = root / "channel-check.json"
    if not path.exists():
        return None
    result = read(path)
    checksum = result.pop("sha256", None)
    if checksum != fingerprint(result) or result.get("manifest_sha256") != meta["manifest_sha256"]:
        raise ValueError("Channel comparison mismatch")
    return result


def verify(root: Path) -> dict:
    manifest = read(root / MANIFEST)
    if not isinstance(manifest, dict) or set(manifest.get("outputs", {})) != set(OUTPUTS):
        raise ValueError("Incomplete run manifest")
    if manifest.get("manifest_sha256") != fingerprint(
        {k: v for k, v in manifest.items() if k != "manifest_sha256"}
    ):
        raise ValueError("Run manifest checksum mismatch")
    for name in OUTPUTS:
        if digest(root / name) != manifest["outputs"][name]:
            raise ValueError(f"Output SHA-256 mismatch: {name}")
    config = manifest["config"]
    events = []
    if "mapping" in config or "mapping_sha256" in config:
        if (fingerprint(config) != manifest["config_sha256"]
                or fingerprint(config.get("mapping")) != config.get("mapping_sha256")):
            raise ValueError("Analyst mapping checksum mismatch")
        annotations.validate(config.get("mapping"))
        with duckdb.connect(str(root / "case.duckdb"), read_only=True) as db:
            rows = db.execute("""SELECT event_id, host, source, kind, object FROM events
                                 WHERE event_id IN (SELECT event_id FROM citations)""").fetchall()
        events = [dict(zip(("event_id", "host", "source", "kind", "object"), row)) for row in rows]
    annotations.check(read(root / "findings.json"), events, config.get("mapping"))
    channel_check(root, manifest)
    return manifest


def now():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def summary(meta, findings, events):
    refs = {e["event_id"]: f"{e['evidence_id']} {e['locator']}" for e in events}
    lines = [f"# {meta['title']}", "", f"Case {meta['case_id']} · Run {meta['run_id']}", "",
             f"{len(events)} observations · {len(findings)} findings · Times in UTC", "",
             "## Evidence and gaps", ""]
    for item in meta["evidence"]:
        lines.append(f"- {item['evidence_id']} · {item['host']} · {item['path']} · {item['status']} · "
                     f"{item['accepted']} accepted, {item['skipped']} skipped, {item['rejected']} rejected · "
                     f"clock adjustment {item['clock_offset_ms']:+} ms")
    undated = sum(e["utc"] is None for e in events)
    gaps = ", ".join(meta["omitted"]) or "none"
    lines += ["", f"Undated observations · {undated}  ", f"Sources excluded by configuration · {gaps}", "",
              "See custody.jsonl for the intake history."]
    for origin in meta["provenance"]:
        lines += ["", f"Source · {origin['title']}", "", origin["description"], "",
                  origin["url"], "", "SHA-256 · " + origin["sha256"]]
    lines += ["", "## Reconstruction", ""]
    if "mapping_sha256" in meta["config"]:
        lines += ["Analyst mapping SHA-256 · " + meta["config"]["mapping_sha256"], ""]
    if not findings:
        lines += ["The observations are available for inspection. No supported action was inferred.", ""]
    for f in findings:
        if not f["event_ids"]:
            raise ValueError("Finding lacks supporting records")
        path = f["host"] + (" → " + f["peer"] if f["peer"] else "")
        lines += [f"### {f['action'].replace('_',' ').title()} · {f['object']}", "",
                  f"{path} · {f['utc'] or 'Undated'} · {f['precision']} · {f['assessment']}", "",
                  f["rationale"], "", "Evidence " + ", ".join(refs[i] for i in f["event_ids"])]
        if f["conflicts"]:
            lines.append("Conflicts " + ", ".join(refs[i] for i in f["conflicts"]))
        if f.get("technique"):
            lines += ["", f"Analyst attribution · {f['technique']} · {f['technique_rule']}"]
        lines.append("")
    lines += ["## Limitations", "", *meta["limitations"], "",
              "Only supported event types contribute to findings. Unknown times and unresolved "
              "claims do not establish an exact action time. Scores are kept separately.", ""]
    return "\n".join(lines)


def reconstruct(case: Path, out: Path, omit=(), *, launch_rule=launches.RULE_VERSION, mapping=None) -> dict:
    if launch_rule not in LAUNCH_RULES:
        raise ValueError(f"Unknown launch rule: {launch_rule}")
    engine = LAUNCH_RULES[launch_rule]
    out = out.resolve()
    if out.exists():
        raise ValueError(f"Output already exists, choose a new run directory: {out}")
    began = now()
    input_id = digest(case)
    data = load_case(case, set(omit))
    if input_id != digest(case):
        raise ValueError("Case manifest changed during ingestion")
    checked = now()
    events = data["events"]
    evidence = data["evidence"]
    present = {e["source"] for e in evidence}
    if set(omit) - present:
        raise ValueError("Cannot omit a source absent from the manifest")
    findings = correlate(events) + engine.infer(events) + transitions.infer(events)
    if data["kind"] == "public" and data["case_id"] == "PUBLIC-NETWORK":
        from .datasets import network
        if data["provenance"] == list(network.SOURCES.values()) and events:
            findings.extend(network.findings(events))
    findings.sort(key=lambda f: (f["utc"] is None, f["utc"], f["finding_id"]))
    config = {"rules": RULE_VERSION, "window_seconds": WINDOW_SECONDS, "omit": sorted(set(omit)),
              "transition_rules": transitions.RULE_VERSION,
              "launch_rules": engine.RULE_VERSION, "launch_window_seconds": engine.WINDOW_SECONDS,
              "clock_offsets_ms": {e["evidence_id"]: e["clock_offset_ms"] for e in evidence}}
    if mapping is not None:
        findings = annotations.annotate(findings, events, mapping)
        config.update(mapping=mapping, mapping_sha256=fingerprint(mapping))
    times = [e["utc"] for e in events if e["utc"]]
    meta = {
        "run_id": uuid4().hex[:12], "case_id": data["case_id"], "title": data["title"],
        "kind": data["kind"], "provenance": data["provenance"], "limitations": data["limitations"],
        "unavailable": data["unavailable"],
        "created_at": began, "versions": {"revenant": __version__, "python": platform.python_version(),
                                           "duckdb": duckdb.__version__},
        "input_id": input_id, "config": config, "config_sha256": fingerprint(config), "omitted": config["omit"],
        "evidence": evidence, "event_count": len(events), "finding_count": len(findings),
        "first_utc": min(times, default=None), "last_utc": max(times, default=None),
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out.parent, prefix=".processing-") as temp:
        root = Path(temp) / "run"
        root.mkdir()
        build_db(root, events, findings)
        write(root / "timeline.csv", csv_text(events))
        write(root / "findings.json", canonical(findings) + "\n")
        write(root / "summary.md", summary(meta, findings, events))
        write(root / "rejections.jsonl", "".join(canonical(row) + "\n" for row in data["rejections"]))
        with (root / "custody.jsonl").open("x", encoding="utf-8", newline="\n") as ledger:
            previous = None
            for event in custody_entries(evidence, began, checked, now()):
                entry = {**event, "run_id": meta["run_id"], "previous": previous}
                previous = fingerprint(entry)
                ledger.write(canonical({**entry, "entry_sha256": previous}) + "\n")
        meta["outputs"] = {name: digest(root / name) for name in OUTPUTS}
        meta["manifest_sha256"] = fingerprint(meta)
        write(root / MANIFEST, json.dumps(meta, ensure_ascii=False, sort_keys=True, indent=2) + "\n")
        verify(root)
        root.rename(out)
    return meta
