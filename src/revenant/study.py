"""Reconstruct all sessions and omissions before opening the first action diary."""

from pathlib import Path
import tempfile

from . import protocol
from .benchmark import aggregate
from .datasets import westminster as study
from .pipeline import canonical, digest, fingerprint, read, reconstruct, verify, write
from .scoring import latest, score

ID = "westminster-launches-v1"
HOLDOUT_ID = "westminster-holdout-v1"
FAMILIES = ("disk", "windows")


def _check_holdout():
    protocol.verify()
    if set(study.HOLDOUT_PINS) != set(study.HOLDOUT):
        raise ValueError("Missing holdout session")
    for field in ("sha256", "path"):
        seen = {item[field] for group in study.PINS.values() for item in group.values()}
        for group in study.HOLDOUT_PINS.values():
            for item in group.values():
                if item[field] in seen:
                    raise ValueError("Overlapping study sources")
                seen.add(item[field])


def _aggregate(entries, holdout):
    report = aggregate(entries)
    if holdout:
        report.update(protocol_sha256=protocol.SHA256,
                      study_note="Two previously unused sessions from the same Windows study. "
                                 "Three launch intervals share the VM clock. Exact seconds are unknown.")
    return report


def _variants(folder):
    return [folder / f"without-{source}" for source in FAMILIES]


def _freeze(folder, slug, cache, download):
    folder.mkdir()
    path = study.evidence(slug, folder / "evidence", cache, download)
    full = reconstruct(path, folder / "run")
    if any(item["rejected"] or not item["accepted"] for item in full["evidence"]):
        raise ValueError(f"Incomplete projection in {slug}")
    for source, directory in zip(FAMILIES, _variants(folder)):
        reconstruct(path, directory, [source])


def _entry(slug, meta, result):
    return {"meta": meta, "result": result, "session_id": slug.upper(), "independent": True,
            "scope": study.SCOPE[slug.split("-")[0]], "label_source": study.reference(slug, "logger")["url"]}


def _summary(slug, meta, result):
    return {"events": meta["event_count"], "findings": meta["finding_count"],
            "timeline_sha256": meta["outputs"]["timeline.csv"],
            "findings_sha256": meta["outputs"]["findings.json"],
            "logger_sha256": study.reference(slug, "logger")["sha256"],
            "labels_sha256": result["truth_sha256"], "evaluation_sha256": fingerprint(result)}


def _report(report):
    def row(name, m):
        def fmt(k):
            return f"{m[k]:.2%}" if m[k] is not None else "N/A"
        return (f"| {name} | {m['matched']}/{m['total']} | {m['false_positives']} | {m['missed']} | "
                f"{m['unresolved']} | {fmt('precision')} | {fmt('recall')} | {fmt('f1')} |")

    lines = ["# Westminster application launches", "",
             "Reconstruction uses Windows Security records and Prefetch execution times. "
             "The researcher's action diary supplies inclusive intervals. "
             "Matching allows no extra tolerance. Exact-second accuracy is unmeasured.", "",
             "| Session | Matched / labels | False positives | Missed | Unresolved | Precision | Recall | F1 |",
             "|---|---:|---:|---:|---:|---:|---:|---:|"]
    lines.extend(row(c["session_id"], c["metrics"]) for c in report["cases"])
    lines.append(row("All sources", report["overall"]))
    lines.extend(row("Without " + r["omitted"], r["metrics"]) for r in report["ablations"])
    lines += ["", "Rates use pooled counts. Unresolved claims remain outside the prediction denominator. "
              + report.get("study_note", "The same guest clock and baseline VM are shared. "
                           "This is a development benchmark."), "",
              "Study by [Abbas (2026), University of Westminster]"
              f"(https://github.com/dx7er/msc-diss-7csef001w/tree/{study.REVISION}).", ""]
    return "\n".join(lines)


def build(out: Path, cache: Path, sessions=None, download=False, *, holdout=False):
    if holdout:
        if sessions is not None and tuple(sessions) != study.HOLDOUT:
            raise ValueError("The holdout must include both fixed sessions in protocol order")
        _check_holdout()
    population = study.HOLDOUT if holdout else study.SESSIONS
    if sessions is None:
        sessions = population
    if (not sessions or len(set(sessions)) != len(sessions)
            or not set(sessions).issubset(population)):
        raise ValueError("Choose distinct Westminster sessions")
    out = out.resolve()
    if out.exists() or cache.resolve().is_relative_to(out):
        raise ValueError("Use a fresh benchmark directory separate from the cache")
    out.parent.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(prefix=".benchmark-", dir=out.parent) as stage:
        root = Path(stage) / "library"
        root.mkdir()
        for slug in sessions:
            _freeze(root / slug, slug, cache, download)

        summaries, entries = {}, []
        for slug in sessions:
            folder = root / slug
            labels = folder / "actions.csv"
            write(labels, study.labels(slug, cache, download))
            result = score(folder / "run", labels, _variants(folder))
            meta = verify(folder / "run")
            entries.append(_entry(slug, meta, result))
            summaries[slug] = _summary(slug, meta, result)

        report = _aggregate(entries, holdout)
        catalog = {"study": HOLDOUT_ID if holdout else ID, "active": sessions[0],
                   "cases": list(sessions), "summaries": summaries,
                   "benchmark_sha256": fingerprint(report)}
        if holdout:
            catalog.update(protocol_sha256=protocol.SHA256)
            protocol.check_sessions(catalog, {e["session_id"].lower(): e["meta"] for e in entries}, population)
        write(root / "benchmark.json", canonical(report) + "\n")
        write(root / "benchmark.md", _report(report))
        write(root / "catalog.json", canonical(catalog) + "\n")
        root.rename(out)
    return report


def verified_report(library: Path, config, cases):
    """Bind the displayed metrics to the selected sessions, their omissions and their answer keys."""
    holdout = config["study"] == HOLDOUT_ID
    if holdout:
        _check_holdout()
        protocol.check_sessions(config, cases, study.HOLDOUT)
    elif config["study"] != ID or not set(cases).issubset(study.SESSIONS):
        raise ValueError("Invalid study population")
    entries, evaluations = [], {}
    for slug, meta in cases.items():
        folder = library / slug
        result = latest(folder / "run", meta)
        if (meta["case_id"] != "PUBLIC-" + slug.upper()
                or not result or result.get("timing") != "interval"
                or _summary(slug, meta, result) != config["summaries"][slug]
                or digest(folder / "actions.csv") != result["truth_sha256"]
                or meta["provenance"] != [study.reference(slug, k) for k in ("security", "prefetch")]):
            raise ValueError(f"Benchmark evaluation mismatch in {slug}")
        for comparison in result["comparisons"]:
            source = comparison["omitted"]
            if source not in FAMILIES:
                raise ValueError("Unexpected benchmark source")
            other = verify(folder / f"without-{source}")
            if (other["run_id"] != comparison["run_id"] or other["input_id"] != meta["input_id"]
                    or other["omitted"] != [source] or other["versions"] != meta["versions"]
                    or other["config"] != {**meta["config"], "omit": [source]}):
                raise ValueError(f"Source comparison mismatch in {slug}")
        entries.append(_entry(slug, meta, result))
        evaluations[slug] = result

    report = _aggregate(entries, holdout)
    if (fingerprint(report) != config.get("benchmark_sha256")
            or report != read(library / "benchmark.json")):
        raise ValueError("Benchmark report mismatch")
    return report, evaluations
