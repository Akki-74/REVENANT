"""Prospective local capture and offline replay of the predeclared workload."""

from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

from . import protocol
from .benchmark import aggregate
from .lab_capture import collect
from .pipeline import canonical, digest, fingerprint, read, reconstruct, verify, write
from .scoring import evaluate, latest, parse_truth, score

ID = "loopback-points-v1"
PROFILES = protocol.PLAN["lab"]
FAMILIES = ("disk", "network")
NOTE = ("CLIENT and SERVER share a machine and clock. Labels mark completed client calls. "
        "Accept times and closed-file modification times can precede those calls. "
        "This controlled workload uses unique object names and sequential operations.")


def _fresh(out):
    if out.is_symlink() or out.exists():
        raise ValueError("Choose a fresh lab output directory")
    out.parent.mkdir(parents=True, exist_ok=True)
    protocol.verify()


def capture(out: Path):
    """Keep the capture independent of the subsequent offline benchmark."""
    _fresh(out)
    with TemporaryDirectory(prefix=".collect-", dir=out.parent) as temp:
        root = Path(temp) / "capture"
        root.mkdir()
        receipts = {}
        for slug, settings in PROFILES.items():
            folder = root / slug
            collect(folder, slug, **settings)
            receipts[slug] = {"input_id": digest(folder / "evidence/manifest.json"),
                              "truth_sha256": digest(folder / "actions.csv")}
        manifest = {"study": ID, "protocol_sha256": protocol.SHA256, "sessions": receipts}
        write(root / "capture.json", canonical({**manifest, "sha256": fingerprint(manifest)}) + "\n")
        root.rename(out)
    return manifest


def _receipt(root):
    manifest = read(root / "capture.json")
    check = manifest.pop("sha256", None)
    if (fingerprint(manifest) != check or manifest.get("study") != ID
            or manifest.get("protocol_sha256") != protocol.SHA256
            or set(manifest.get("sessions", {})) != set(PROFILES)):
        raise ValueError("Capture receipt or protocol mismatch")
    return manifest["sessions"]


def _freeze(folder, slug, path, receipt):
    if digest(path) != receipt["input_id"]:
        raise ValueError(f"Capture manifest mismatch in {slug}")
    raw = read(path)
    if (raw.get("kind") != "lab" or raw.get("case_id") != "LAB-" + slug.upper()
            or len(raw["evidence"]) != 2 or {e["source"] for e in raw["evidence"]} != set(FAMILIES)
            or any(e["path"] != e["source"] + ".jsonl" or e.get("clock_offset_ms", 0)
                   for e in raw["evidence"])):
        raise ValueError(f"Unexpected lab evidence in {slug}")
    folder.mkdir()
    for omitted in (None, *FAMILIES):
        destination = folder / ("without-" + omitted if omitted else "run")
        meta = reconstruct(path, destination, [omitted] if omitted else [])
        if (meta["input_id"] != receipt["input_id"]
                or any(item["rejected"] or item["skipped"] or
                       item["accepted"] != (16 if item["source"] == "disk" else 20)
                       for item in meta["evidence"] if item["status"] == "verified")):
            raise ValueError(f"Incomplete lab observations in {slug}")


def _summary(meta, result):
    return {"events": meta["event_count"], "findings": meta["finding_count"],
            "timeline_sha256": meta["outputs"]["timeline.csv"],
            "findings_sha256": meta["outputs"]["findings.json"],
            "input_id": meta["input_id"], "labels_sha256": result["truth_sha256"],
            "evaluation_sha256": fingerprint(result)}


def _check_truth(truth):
    contacts = {a["object"] for a in truth if a["action"] == "connection"}
    saves = {a["object"] for a in truth if a["action"] == "file_save"}
    if (len(truth) != 36 or len(contacts) != 20 or len(saves) != 16 or not saves <= contacts
            or any((a["host"], a["peer"]) != ("CLIENT", "SERVER") or "end_utc" in a for a in truth)):
        raise ValueError("Expected 20 labeled connections and 16 acknowledged writes")
    return contacts - saves


def _check_results(folder, truth, result, meta):
    findings = read(folder / "run/findings.json")
    actual = evaluate(findings, truth)
    if any(result[k] != value for k, value in actual.items() if k != "comparisons"):
        raise ValueError("Client diary and full run scores differ")
    for comparison in result["comparisons"]:
        source = comparison["omitted"]
        if source not in FAMILIES:
            raise ValueError("Unexpected source comparison")
        path = folder / ("without-" + source)
        other = verify(path)
        if (other["run_id"] != comparison["run_id"] or other["input_id"] != meta["input_id"]
                or other["case_id"] != meta["case_id"] or other["versions"] != meta["versions"]
                or other["omitted"] != [source] or other["config"] != {**meta["config"], "omit": [source]}):
            raise ValueError("Lab comparison mismatch")
        variant = evaluate(read(path / "findings.json"), truth)
        if (any(variant[k] != comparison[k] for k in ("matched", "same_second"))
                or any(len(variant[k]) != comparison[k] for k in ("false_positives", "unresolved"))):
            raise ValueError("Source omission score mismatch")
    return findings


def _report(root, summaries, cases):
    entries, evaluations = [], {}
    controls = {"total": 0, "false_saves": 0, "unresolved": 0}
    by_action = {"connection": Counter(), "file_save": Counter()}
    seen = set()
    for slug, meta in cases.items():
        folder = root / slug
        result = latest(folder / "run", meta)
        if (not result or _summary(meta, result) != summaries[slug]
                or meta["case_id"] != "LAB-" + slug.upper() or meta.get("kind") != "lab"
                or digest(folder / "actions.csv") != result["truth_sha256"]):
            raise ValueError(f"Lab evaluation mismatch in {slug}")
        truth = parse_truth((folder / "actions.csv").read_bytes())
        negatives = _check_truth(truth)
        objects = {a["object"] for a in truth}
        if seen & objects:
            raise ValueError("Lab sessions share object names")
        seen.update(objects)
        findings = _check_results(folder, truth, result, meta)
        controls["total"] += len(negatives)
        for f in findings:
            if f["action"] == "file_save" and f["object"] in negatives:
                key = "unresolved" if f["assessment"] == "unresolved" else "false_saves"
                controls[key] += 1

        refs = {a["action_id"]: a for a in truth}
        for row in truth:
            by_action[row["action"]]["total"] += 1
        for pair in result["matches"]:
            stats = by_action[refs[pair["action_id"]]["action"]]
            stats["matched"] += 1
            stats["same_second"] += int(pair["delta_seconds"] == 0)
        # Add client timestamps to the display copy only. Preserve the frozen score file.
        evaluations[slug] = {**result, "matches": [
            {**m, "reference_utc": refs[m["action_id"]]["utc"]} for m in result["matches"]]}
        settings = PROFILES[slug]
        scope = (f"20 connections, 16 file saves and 4 connection-only controls. "
                 f"{settings['size']:,} bytes per write. Mean pause {settings['gap_ms']} ms. "
                 f"Added acknowledgement delay {settings['ack_ms']} ms.")
        entries.append({"meta": meta, "result": result, "session_id": slug,
                        "label_source": "Client connect return and verified write acknowledgement",
                        "scope": scope, "independent": True})
    report = aggregate(entries)
    report.update(timing="point", protocol_sha256=protocol.SHA256, study_note=NOTE,
                  controls=controls, by_action={k: {n: c[n] for n in ("total", "matched", "same_second")}
                                                for k, c in by_action.items()})
    return report, evaluations


def _markdown(report):
    def line(name, stats):
        precision = "N/A" if stats["precision"] is None else f"{stats['precision']:.2%}"
        return (f"| {name} | {stats['matched']}/{stats['total']} | {stats['same_second']} | "
                f"{stats['recovery']:.2%} | {precision} | {stats['recall']:.2%} | {stats['f1']:.2%} | "
                f"{stats['false_positives']} | {stats['unresolved']} |")

    rows = ["# Controlled loopback activity", "", NOTE, "",
            "Matching uses whole UTC calendar seconds with a two-second tolerance. "
            "Same-second recovery includes all labels in the denominator.", "",
            "| Session | Matches | Same second | Recovery | Precision | Recall | F1 | False positives | Unresolved |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    rows.extend(line(row["session_id"], row["metrics"]) for row in report["cases"])
    rows.append(line("All sessions", report["overall"]))
    rows.extend(line("Without " + row["omitted"], row["metrics"]) for row in report["ablations"])
    controls = report["controls"]
    rows.extend(["", f"{controls['total']} connection-only controls produced {controls['false_saves']} false "
                 f"saves and {controls['unresolved']} unresolved claims.", ""])
    for name, stats in report["by_action"].items():
        rows.append(f"- {name.replace('_', ' ').title()} · {stats['same_second']}/{stats['total']} in the same second")
    return "\n".join(rows) + "\n"


def build(capture: Path, out: Path):
    """Rebuild a complete set offline. Do not access the client CSVs until all 12 runs exist."""
    if out.resolve().is_relative_to(capture.resolve()):
        raise ValueError("Store analysis outside the capture")
    _fresh(out)
    receipts = _receipt(capture)
    with TemporaryDirectory(prefix=".replay-", dir=out.parent) as stage:
        root = Path(stage) / "library"
        root.mkdir()
        for slug in PROFILES:
            _freeze(root / slug, slug, capture / slug / "evidence/manifest.json", receipts[slug])
        summaries, cases = {}, {}
        for slug in PROFILES:
            folder = root / slug
            source = capture / slug / "actions.csv"
            labels = folder / "actions.csv"
            labels.write_bytes(source.read_bytes())
            if digest(labels) != receipts[slug]["truth_sha256"]:
                raise ValueError(f"Client label mismatch in {slug}")
            result = score(folder / "run", labels, [folder / ("without-" + f) for f in FAMILIES])
            cases[slug] = verify(folder / "run")
            summaries[slug] = _summary(cases[slug], result)
        report, _ = _report(root, summaries, cases)
        config = {"study": ID, "protocol_sha256": protocol.SHA256, "active": next(iter(PROFILES)),
                  "cases": list(PROFILES), "summaries": summaries, "benchmark_sha256": fingerprint(report)}
        protocol.check_sessions(config, cases, PROFILES)
        write(root / "benchmark.json", canonical(report) + "\n")
        write(root / "benchmark.md", _markdown(report))
        write(root / "catalog.json", canonical(config) + "\n")
        root.rename(out)
    return report


def verified_report(library, config, cases):
    protocol.verify()
    protocol.check_sessions(config, cases, PROFILES)
    report, scores = _report(library, config["summaries"], cases)
    if report != read(library / "benchmark.json") or fingerprint(report) != config.get("benchmark_sha256"):
        raise ValueError("Lab report mismatch")
    return report, scores
