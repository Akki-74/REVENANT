"""Independent scoring populations, disjoint sessions, and paired ablations."""

from copy import deepcopy

import pytest

from revenant.benchmark import aggregate
from revenant.pipeline import fingerprint
from revenant.scoring import TOLERANCE, evaluate


def _session(name, sources=("windows", "disk"), *, sparse=False, interval=False):
    # Deliberately reuse action/finding IDs between sessions. They are local IDs.
    def action(i):
        return {"action": "file_save", "host": "A", "peer": "B", "object": str(i),
                "utc": "2026-01-01T00:00:00Z"}

    truth = [dict(action(i), action_id=str(i)) for i in range(4 if sparse else 1)]
    if interval:
        for row in truth:
            row["end_utc"] = "2026-01-01T00:00:02Z"
    findings = [dict(action(i), finding_id=str(i), assessment="single-source", precision="second")
                for i in ([0, 1, 4, 5] if sparse else [0])]
    if sparse:
        findings[1]["utc"] = "2026-01-01T00:00:01Z"
        findings[-1]["assessment"] = "unresolved"
    meta = {
        "case_id": name, "kind": "lab", "run_id": "full-" + name, "omitted": [],
        "manifest_sha256": fingerprint(["run", name]), "input_id": fingerprint(["case", name]),
        "versions": {"revenant": "0.3.0"}, "config": {"rules": "v1", "window_seconds": 2,
                                                    "clock_offsets_ms": {name: 0}, "omit": []},
        "finding_count": len(findings),
        "evidence": [{"source": source, "status": "verified", "accepted": 1,
                      "sha256": fingerprint([source, name])} for source in sources],
    }
    result = evaluate(findings, truth)
    result.update(run_id=meta["run_id"], manifest_sha256=meta["manifest_sha256"],
                  tolerance_seconds=None if interval else TOLERANCE, truth_sha256=fingerprint([name, truth]))
    for source in sources:
        result["comparisons"].append({
            "omitted": source, "run_id": name + "-" + source,
            "matched": 0, "same_second": None if interval else 0, "false_positives": 0, "unresolved": 1,
        })
    return {"session_id": "session-" + name, "label_source": "Test only", "independent": True,
            "meta": meta, "result": result}


def test_micro_metrics_across_distinct_populations_and_paired_ablations():
    first = _session("A")
    second = _session("B", ("memory", "windows"), sparse=True)
    second["scope"] = "Test population B"
    original = deepcopy([first, second])
    report = aggregate([second, first])
    assert report == aggregate([first, second])
    assert original == [first, second]
    assert report["case_count"] == 2
    assert report["overall"] == {
        "total": 5, "predicted": 4, "matched": 3, "same_second": 2, "false_positives": 1,
        "missed": 2, "unresolved": 1, "precision": 3/4, "recall": 3/5, "f1": 6/9, "recovery": 2/5,
    }
    a, b = report["cases"]
    assert a["case_id"] == "A" and a["scope"] == ""
    assert b["scope"] == "Test population B" and b["metrics"]["recall"] == 0.5
    disk, memory, windows = report["ablations"]
    assert disk["omitted"] == "disk" and disk["baseline"] == a["metrics"]
    assert memory["omitted"] == "memory" and memory["baseline"] == b["metrics"]
    assert windows["case_count"] == 2 and windows["baseline"] == report["overall"]
    assert windows["metrics"]["precision"] is None
    assert windows["metrics"]["recall"] == windows["metrics"]["f1"] == 0
    assert windows["metrics"]["missed"] == 5 and windows["metrics"]["unresolved"] == 2


def test_single_case_and_ablations_are_stable_under_reordering():
    case = _session("A")
    report = aggregate([case])
    assert report["overall"] == report["cases"][0]["metrics"]
    case["result"]["comparisons"].reverse()
    case["meta"]["evidence"].reverse()
    assert report == aggregate([case])


@pytest.mark.parametrize("field", ["session_id", "case_id", "input_id", "run_id",
                                   "truth_sha256", "evidence", "leak"])
def test_overlapping_inputs_are_rejected(field):
    first, second = _session("A"), _session("B")
    if field == "session_id":
        second[field] = first[field]
    elif field == "truth_sha256":
        second["result"][field] = first["result"][field]
    elif field == "leak":
        second["meta"]["evidence"][0]["sha256"] = first["result"]["truth_sha256"]
    else:
        second["meta"][field] = first["meta"][field]
    with pytest.raises(ValueError, match="Overlapping"):
        aggregate([first, second])


@pytest.mark.parametrize("mutate", [
    lambda c: c.update(independent=False),
    lambda c: c.update(label_source=" "),
    lambda c: c["meta"].update(kind="synthetic"),
    lambda c: c["meta"].update(omitted=["disk"]),
    lambda c: c["meta"]["evidence"][0].update(accepted=0),
    lambda c: c["meta"]["evidence"][0].update(status="omitted"),
    lambda c: c["meta"]["config"].update(rules="changed"),
    lambda c: c["result"].update(manifest_sha256="altered"),
    lambda c: c["result"].update(tolerance_seconds=5),
    lambda c: c["result"].update(total=0),
    lambda c: c["result"].update(same_second=2),
    lambda c: c["result"]["matches"].clear(),
    lambda c: c["result"]["comparisons"].pop(),
    lambda c: c["result"]["comparisons"][0].update(omitted="disk"),
    lambda c: c["result"]["comparisons"][0].update(false_positives=-1),
])
def test_invalid_session_blocks_entire_benchmark(mutate):
    case = _session("B")
    mutate(case)
    with pytest.raises(ValueError):
        aggregate([_session("A"), case])


def test_missing_populations_are_not_scored():
    for entries in ([], [{}]):
        with pytest.raises(ValueError):
            aggregate(entries)


def test_interval_benchmark_keeps_all_exact_second_statistics_unmeasured():
    report = aggregate([_session("A", interval=True), _session("B", sparse=True, interval=True)])
    assert report["timing"] == "interval" and report["tolerance_seconds"] is None
    assert report["overall"]["matched"] == 3 and report["overall"]["recall"] == 3/5
    assert report["overall"]["precision"] == 3/4 and report["overall"]["f1"] == 6/9
    stats = [report["overall"]]
    for case in report["cases"]:
        stats.append(case["metrics"])
        stats.extend(a["metrics"] for a in case["ablations"])
    for cohort in report["ablations"]:
        stats.extend([cohort["metrics"], cohort["baseline"]])
    assert all(m["same_second"] is m["recovery"] is None for m in stats)


def test_cannot_mix_point_and_interval_sessions():
    with pytest.raises(ValueError, match="Incompatible label timing"):
        aggregate([_session("A"), _session("B", interval=True)])


@pytest.mark.parametrize("mutate", [
    lambda r: r.update(tolerance_seconds=0),
    lambda r: r.update(same_second=1),
    lambda r: r.update(recovery=1),
    lambda r: r["comparisons"][0].update(same_second=0),
    lambda r: r["matches"][0].update(delta_seconds=0),
    lambda r: r["matches"][0].update(end_utc="2025-01-01T00:00:00Z"),
])
def test_inconsistent_interval_scores_rejected(mutate):
    case = _session("A", interval=True)
    mutate(case["result"])
    with pytest.raises(ValueError):
        aggregate([case])
