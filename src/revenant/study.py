"""Reconstruct all sessions and omissions before opening the first action diary."""

from functools import partial
from hashlib import sha256
from pathlib import Path
import tempfile

from . import protocol
from .benchmark import aggregate
from .datasets import westminster as study
from .pipeline import canonical, fingerprint, read, reconstruct, verify, write
from .scoring import evaluate, latest, parse_truth, score

ID = "westminster-launches-v1"
HOLDOUT_ID = "westminster-holdout-v1"
PAIRED_ID = "westminster-paired-v1"
RETROSPECTIVE_ID = "westminster-retrospective-v1"
RETROSPECTIVE = study.SESSIONS + study.HOLDOUT + study.PAIRED
FAMILIES = ("disk", "windows")
INTENT_SHA = "b6e3315bff2263c4163c2b692b1cc753f9f68a1b9452e5d5db1be05add8ac134"
PAIRED_SHA = "1f30a94f1c83cd760ac7b843be48bd7bbde6508abefb70130c70e53d6593934f"
EPISODE_SHA = "cc2026c328017ceed8994d6d0e4300513d299b59ed2215c613f499b25671071a"
REGISTRIES = {"westminster": "6b07894e8ab7eafa3bd7b209099c0129046046ca5c300fa98add2a7f27811c61",
              "holdout": "7a9aeccf154f16653de3b3e0115ee7c22ea3c64d51c871b4e482cbc0779dbdd4",
              "paired": PAIRED_SHA}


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


def _check_pair():
    _check_holdout()
    protocol._check(protocol.ROOT / "intent.py", INTENT_SHA)
    path = protocol.ROOT / "datasets" / "paired.json"
    protocol._check(path, PAIRED_SHA)
    if read(path) != study.PAIRED_PINS or tuple(study.PAIRED_PINS) != study.PAIRED:
        raise ValueError("Paired source registry changed")
    seen = set()
    for population in (study.PINS, study.HOLDOUT_PINS, study.PAIRED_PINS):
        for roles in population.values():
            for item in roles.values():
                if seen.intersection(item.values()):
                    raise ValueError("Overlapping study sources")
                seen.update(item.values())


def _check_retrospective():
    _check_pair()
    protocol._check(protocol.ROOT / "episodes.py", EPISODE_SHA)
    for name, pins in (("westminster", study.PINS), ("holdout", study.HOLDOUT_PINS)):
        path = protocol.ROOT / "datasets" / f"{name}.json"
        protocol._check(path, REGISTRIES[name])
        if read(path) != pins:
            raise ValueError("Retrospective source registry changed")


def _changes(current, previous):
    """Compare reference IDs inside one session. Finding IDs are specific to a rule."""
    def matched(entry):
        return {m["action_id"] for m in entry["result"]["matches"]}

    after, before = matched(current), matched(previous)
    if (current["session_id"] != previous["session_id"]
            or after.union(current["result"]["missed"]) != before.union(previous["result"]["missed"])):
        raise ValueError("Retrospective action populations disagree")
    return {"session_id": current["session_id"], "retained": sorted(after & before),
            "lost": sorted(before - after), "gained": sorted(after - before)}


def _aggregate(entries, holdout, baseline, retrospective=False):
    report = aggregate(entries)
    if retrospective:
        report.update(retrospective=True, rule="episode-1", baseline={**aggregate(baseline), "rule": "intent-1"},
                      intent_sha256=INTENT_SHA, episode_sha256=EPISODE_SHA, registries_sha256=REGISTRIES.copy(),
                      action_changes=[_changes(a, b) for a, b in zip(entries, baseline, strict=True)],
                      study_note="Retrospective comparison of episode-1 and intent-1. All 12 sessions "
                                 "were examined previously and are not independent holdouts. They share "
                                 "a VM baseline and clock. The results cannot establish performance on new data.")
    elif baseline:
        report.update(baseline=aggregate(baseline), intent_sha256=INTENT_SHA, pins_sha256=PAIRED_SHA,
                      study_note="Three reserved Windows sessions share a VM and clock. Each source "
                                 "omission includes sessions with zero matching rows. An existing "
                                 "process can open a window without a recorded process start.")
    if holdout:
        report.update(protocol_sha256=protocol.SHA256,
                      study_note="Two previously unused sessions from the same Windows study. "
                                 "Three launch intervals share the VM clock. Exact seconds are unknown.")
    return report


def _variants(folder):
    return [folder / f"without-{source}" for source in FAMILIES]


def _freeze(folder, slug, cache, download, *, retrospective=False):
    folder.mkdir()
    path = study.evidence(slug, folder / "evidence", cache, download)
    paired = slug in study.PAIRED
    if retrospective:
        rules = [(folder, "episode-1"), (folder / "baseline", "intent-1")]
    elif paired:
        rules = [(folder, "intent-1"), (folder / "baseline", "launch-1")]
    else:
        rules = [(folder, "launch-1")]
    for target, rule in rules:
        full = reconstruct(path, target / "run", launch_rule=rule)
        if any(item["rejected"] or (not paired and not item["accepted"]) for item in full["evidence"]):
            raise ValueError(f"Incomplete projection in {slug}")
        for source, directory in zip(FAMILIES, _variants(target)):
            reconstruct(path, directory, [source], launch_rule=rule)


def _entry(slug, meta, result):
    entry = {"meta": meta, "result": result, "session_id": slug.upper(), "independent": True,
             "scope": study.SCOPE[slug.split("-")[0]], "label_source": study.reference(slug, "logger")["url"]}
    if slug in study.PAIRED:
        entry["empty_projections"] = {"windows": study.reference(slug, "security")["sha256"],
                                      "disk": study.reference(slug, "prefetch")["sha256"]}
        for e in meta["evidence"]:
            if not e["accepted"]:
                entry["scope"] += f" No in-scope {e['source']} records."
    return entry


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
    if "baseline" in report:
        base = report["baseline"]
        label = "intent-1" if report.get("retrospective") else "Legacy"
        lines.extend(row(label + " " + c["session_id"], c["metrics"]) for c in base["cases"])
        lines.append(row(label + " all sources", base["overall"]))
        lines.extend(row(label + " without " + r["omitted"], r["metrics"]) for r in base["ablations"])
        if report.get("retrospective"):
            lines[0] = "# Westminster application launches · Retrospective comparison"
            lines += ["", "The first rows use episode-1. Both rules use identical evidence and labels.", "",
                      "| Session | Retained action IDs | Lost | Gained |", "|---|---|---|---|"]
            for change in report["action_changes"]:
                groups = [", ".join(change[k]) or "None" for k in ("retained", "lost", "gained")]
                lines.append(f"| {change['session_id']} | " + " | ".join(groups) + " |")
        else:
            lines += ["", "The first rows use intent-1. Legacy rows use launch-1 on the same inputs."]
    lines += ["", "Rates use pooled counts. Unresolved claims remain outside the prediction denominator. "
              + report.get("study_note", "The same guest clock and baseline VM are shared. "
                           "This is a development benchmark."), "",
              "Study by [Abbas (2026), University of Westminster]"
              f"(https://github.com/dx7er/msc-diss-7csef001w/tree/{study.REVISION}).", ""]
    return "\n".join(lines)


def build(out: Path, cache: Path, sessions=None, download=False, *, holdout=False, paired=False,
          retrospective=False):
    if retrospective:
        if paired or holdout or sessions is not None:
            raise ValueError("Retrospective comparison requires all 12 previous sessions and no other selection")
        _check_retrospective()
    elif paired:
        if holdout or sessions is not None:
            raise ValueError("Paired evaluation requires all three reserved sessions and no other selection")
        _check_pair()
    if holdout:
        if sessions is not None and tuple(sessions) != study.HOLDOUT:
            raise ValueError("The holdout must include both fixed sessions in protocol order")
        _check_holdout()
    if retrospective:
        population, study_id = RETROSPECTIVE, RETROSPECTIVE_ID
    elif paired:
        population, study_id = study.PAIRED, PAIRED_ID
    elif holdout:
        population, study_id = study.HOLDOUT, HOLDOUT_ID
    else:
        population, study_id = study.SESSIONS, ID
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
        freeze = partial(_freeze, retrospective=True) if retrospective else _freeze
        for slug in sessions:
            freeze(root / slug, slug, cache, download)

        summaries, entries, baseline = {}, [], []
        for slug in sessions:
            folder = root / slug
            labels = folder / "actions.csv"
            write(labels, study.labels(slug, cache, download))
            result = score(folder / "run", labels, _variants(folder))
            meta = verify(folder / "run")
            entries.append(_entry(slug, meta, result))
            summaries[slug] = _summary(slug, meta, result)
            if paired or retrospective:
                old = folder / "baseline"
                before = score(old / "run", labels, _variants(old))
                original = verify(old / "run")
                _same_pair(meta, original, result, before, retrospective=retrospective)
                baseline.append(_entry(slug, original, before))
                summaries[slug]["baseline"] = _summary(slug, original, before)

        report = _aggregate(entries, holdout, baseline, retrospective)
        catalog = {"study": study_id, "active": sessions[0],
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


def _same_pair(meta, original, result, before, *, retrospective=False):
    current, previous = ("episode-1", "intent-1") if retrospective else ("intent-1", "launch-1")
    if (meta["input_id"] != original["input_id"] or meta["versions"] != original["versions"]
            or meta["outputs"]["timeline.csv"] != original["outputs"]["timeline.csv"]
            or meta["config"]["launch_rules"] != current
            or original["config"] != {**meta["config"], "launch_rules": previous}
            or any(meta["config"]["clock_offsets_ms"].values())
            or result["truth_sha256"] != before["truth_sha256"]):
        raise ValueError("Paired runs require identical inputs, observations and labels")


def _verified_score(folder, slug, meta, summary, labels):
    result = latest(folder / "run", meta)
    raw = labels.read_bytes()
    if (meta["case_id"] != "PUBLIC-" + slug.upper()
            or not result or result.get("timing") != "interval"
            or _summary(slug, meta, result) != summary
            or sha256(raw).hexdigest() != result["truth_sha256"]
            or meta["provenance"] != [study.reference(slug, k) for k in ("security", "prefetch")]):
        raise ValueError(f"Benchmark evaluation mismatch in {slug}")
    truth = parse_truth(raw)
    expected = evaluate(read(folder / "run" / "findings.json"), truth)
    if any(key not in result or result[key] != value for key, value in expected.items() if key != "comparisons"):
        raise ValueError(f"Benchmark match mismatch in {slug}")
    for comparison in result["comparisons"]:
        source = comparison["omitted"]
        if source not in FAMILIES:
            raise ValueError("Unexpected benchmark source")
        path = folder / f"without-{source}"
        other = verify(path)
        if (other["run_id"] != comparison["run_id"] or other["input_id"] != meta["input_id"]
                or other["case_id"] != meta["case_id"]
                or other["omitted"] != [source] or other["versions"] != meta["versions"]
                or other["config"] != {**meta["config"], "omit": [source]}):
            raise ValueError(f"Source comparison mismatch in {slug}")
        findings = read(path / "findings.json")
        reduced = evaluate(findings, truth)
        claims = [f"{f['action']} ({f['object']})" for f in findings if f["assessment"] == "unresolved"]
        if (comparison["matched"] != reduced["matched"] or comparison["same_second"] != reduced["same_second"]
                or comparison["false_positives"] != len(reduced["false_positives"])
                or comparison["unresolved"] != len(reduced["unresolved"])
                or comparison.get("unresolved_claims") != claims
                or comparison["lost_actions"] != sorted(set(reduced["missed"]) - set(result["missed"]))
                or comparison["gained_actions"] != sorted(set(result["missed"]) - set(reduced["missed"]))):
            raise ValueError(f"Benchmark source score mismatch in {slug}")
    return result


def verified_report(library: Path, config, cases):
    """Bind the displayed metrics to the selected sessions, their omissions and their answer keys."""
    holdout = config["study"] == HOLDOUT_ID
    retrospective = config["study"] == RETROSPECTIVE_ID
    paired = config["study"] == PAIRED_ID or retrospective
    if retrospective:
        _check_retrospective()
        if (tuple(cases) != RETROSPECTIVE or config["active"] != RETROSPECTIVE[0]
                or tuple(config["cases"]) != RETROSPECTIVE or set(config["summaries"]) != set(RETROSPECTIVE)):
            raise ValueError("Incomplete retrospective study")
    elif paired:
        _check_pair()
        if (tuple(cases) != study.PAIRED or config["active"] != study.PAIRED[0]
                or set(config["summaries"]) != set(study.PAIRED)):
            raise ValueError("Incomplete paired study")
    elif holdout:
        _check_holdout()
        protocol.check_sessions(config, cases, study.HOLDOUT)
    elif config["study"] != ID or not set(cases).issubset(study.SESSIONS):
        raise ValueError("Invalid study population")
    entries, evaluations, baseline = [], {}, []
    for slug, meta in cases.items():
        folder = library / slug
        summary = config["summaries"][slug].copy()
        old_summary = summary.pop("baseline", None) if paired else None
        labels = folder / "actions.csv"
        result = _verified_score(folder, slug, meta, summary, labels)
        if paired:
            old = folder / "baseline"
            original = verify(old / "run")
            before = _verified_score(old, slug, original, old_summary, labels)
            _same_pair(meta, original, result, before, retrospective=retrospective)
            baseline.append(_entry(slug, original, before))
        entries.append(_entry(slug, meta, result))
        evaluations[slug] = result

    report = _aggregate(entries, holdout, baseline, retrospective)
    if (fingerprint(report) != config.get("benchmark_sha256")
            or report != read(library / "benchmark.json")):
        raise ValueError("Benchmark report mismatch")
    return report, evaluations
