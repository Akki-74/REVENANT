"""Independent evaluation, source comparisons, and PRD acceptance case A6."""

from pathlib import Path

import pytest

from revenant.pipeline import digest, reconstruct, verify
from revenant.scoring import evaluate, latest, parse_truth, score


ROOT = Path(__file__).resolve().parents[1]
CASE = ROOT / "fixtures/demo/manifest.json"
KEY = ROOT / "validation/demo/actions.csv"
HEADER = "action_id,action,host,peer,object,utc\n"
ROW = "A1,file_save,WS01,FS01,forecast.xlsx,2026-11-12T09:12:48Z\n"


def reference(action_id="A1", **overrides):
    return {"action_id": action_id, "action": "file_save", "host": "WS01", "peer": "FS01",
            "object": "forecast.xlsx", "utc": "2026-11-12T09:12:48Z", **overrides}


def prediction(finding_id="F1", **overrides):
    record = reference()
    del record["action_id"]
    return {**record, "finding_id": finding_id, "precision": "microsecond",
            "assessment": "single-source", "event_ids": ["source1"], **overrides}


def test_csv_accepts_bom_and_an_empty_peer():
    raw = (HEADER + ROW.replace(",FS01,", ",,")).encode("utf-8-sig")
    assert parse_truth(raw) == [reference(peer="")]


@pytest.mark.parametrize("text", [
    ROW,
    HEADER + ROW + ROW,
    HEADER + ROW.replace(",WS01,", ",,"),
    HEADER + ROW.replace("48Z", "48"),
    HEADER + ROW.replace(":48Z", "Z"),
    HEADER + ROW.replace("48Z", "66Z"),
    HEADER + ROW.replace("48Z", "48+00:99"),
    HEADER + ROW.replace("48Z", "48Z,extra"),
    HEADER.rstrip() + ",host\n" + ROW.rstrip() + ",WS02\n",
    HEADER.rstrip() + ",\n" + ROW.rstrip() + ",unused\n",
    HEADER.rstrip() + ",technique\n" + ROW,
])
def test_invalid_reference_keys_fail_before_scoring(text):
    with pytest.raises(ValueError):
        parse_truth(text.encode())


def test_priority_and_stable_one_to_one_matching():
    # An earlier, in-tolerance reference cannot consume the sole exact match.
    actions = [reference("earlier", utc="2026-11-12T09:12:47Z"), reference("exact")]
    [match] = evaluate([prediction()], actions)["matches"]
    assert match == {"action_id": "exact", "finding_id": "F1", "delta_seconds": 0}

    duplicates = [prediction("F3"), prediction("F1"), prediction("F2")]
    result = evaluate(duplicates, actions)
    assert result == evaluate(duplicates[::-1], actions[::-1])
    assert result["matched"] == 2
    assert result["recovery"] == 0.5
    assert result["precision"] == pytest.approx(2 / 3)
    assert result["false_positives"] == ["F3"]
    assert {m["finding_id"] for m in result["matches"]} == {"F1", "F2"}
    assert {m["action_id"] for m in result["matches"]} == {"earlier", "exact"}
    assert result["ties"][0]["finding_ids"] == ["F1", "F2", "F3"]


def test_duplicate_reference_labels_report_ties_without_reusing_findings():
    result = evaluate([prediction()], [reference("A2"), reference("A1")])
    assert result["ties"][0]["action_ids"] == ["A1", "A2"]
    assert result["missed"] == ["A2"]
    assert result["recovery"] == 0.5


def test_calendar_seconds_are_utc_and_never_rounded():
    truth = [reference(utc="2026-11-12T00:00:00+05:30")]
    previous = evaluate([prediction(utc="2026-11-11T18:29:59.999999Z")], truth)
    exact = evaluate([prediction(utc="2026-11-11T18:30:00.999999Z")], truth)
    assert previous["recovery"] == 0
    assert previous["precision"] == 1
    assert previous["matches"][0]["delta_seconds"] == -1
    assert exact["same_second"] == 1


@pytest.mark.parametrize("delta", [-3, -2, 2, 3])
def test_tolerance_is_symmetric_and_does_not_inflate_exact_recovery(delta):
    found = prediction(utc=f"2026-11-12T09:12:{48 + delta}Z")
    result = evaluate([found], [reference()])
    assert result["matched"] == int(abs(delta) <= 2)
    assert result["recovery"] == 0


@pytest.mark.parametrize("change", [
    {"host": "WS02"}, {"peer": "FS02"}, {"object": "other.xlsx"}, {"action": "document_open"},
    {"precision": "minute"}, {"utc": None}, {"host": "FS01", "peer": "WS01"},
])
def test_mismatched_identity_or_imprecise_time_never_scores(change):
    result = evaluate([prediction(**change)], [reference()])
    assert result["missed"] == ["A1"]
    assert result["false_positives"] == ["F1"]
    assert result["precision"] == result["recovery"] == 0


def test_empty_denominators_and_unresolved_status():
    empty = evaluate([], [])
    assert empty["precision"] is empty["recovery"] is empty["technique_coverage"] is None
    result = evaluate([prediction(assessment="unresolved")], [reference()])
    assert result["precision"] is None
    assert result["recovery"] == 0
    assert result["unresolved"] == ["F1"]
    assert result["false_positives"] == []
    assert result["missed"] == ["A1"]


def test_coverage_requires_distinct_correctly_attributed_and_cited_techniques():
    truth = [reference(str(i), object=str(i), technique=tag)
             for i, tag in enumerate(["alpha", "alpha", "beta", "gamma"])]
    predictions = [prediction(str(i), object=str(i), technique=tag,
                              event_ids=[] if i == 2 else ["ev1"])
                   for i, tag in enumerate(["alpha", "alpha", "beta", "unrelated"])]
    result = evaluate(predictions, truth)
    assert result["same_second"] == 4
    assert result["technique_coverage"] == pytest.approx(1 / 3)
    assert result["unsupported_techniques"] == ["beta", "gamma"]


def test_a6_changing_answer_key_never_changes_frozen_runs(tmp_path):
    run, repeat = tmp_path / "first", tmp_path / "second"
    meta = reconstruct(CASE, run)
    assert latest(run, meta) is None
    original = score(run, KEY)
    changed_key = tmp_path / "changed.csv"
    changed_key.write_bytes(KEY.read_bytes().replace(b"A04,file_save,WS01", b"A04,file_save,WS02"))
    changed = score(run, changed_key)
    assert original["recovery"] == 1 and original["total"] == 5
    assert original["truth_sha256"] != changed["truth_sha256"]
    assert changed["missed"] == ["A04"]
    assert changed["same_second"] == 4
    assert len(changed["false_positives"]) == 1
    assert len(list((run / "evaluations").glob("*.json"))) == 2
    assert latest(run, meta) == changed
    assert verify(run) == meta
    reconstruct(CASE, repeat)
    for name in ("timeline.csv", "findings.json"):
        assert digest(run / name) == digest(repeat / name)


def test_source_comparisons_measure_omissions_against_full_case(tmp_path):
    baseline = tmp_path / "baseline"
    meta = reconstruct(CASE, baseline)
    variants = []
    for source in ("disk", "memory", "network", "windows"):
        other = tmp_path / source
        reconstruct(CASE, other, omit=[source])
        variants.append(other)
    result = score(baseline, KEY, variants)
    assert latest(baseline, meta) == result
    by_source = {item["omitted"]: item for item in result["comparisons"]}
    disk = by_source["disk"]
    assert disk["lost_actions"] == ["A04"]
    assert disk["unresolved"] == 1 and disk["matched"] == 4
    assert disk["unresolved_claims"] == ["file_save (Forecast.xlsx)"]
    assert by_source["network"]["lost_actions"] == ["A03"]
    assert by_source["memory"]["lost_actions"] == []
    assert by_source["windows"]["lost_actions"] == ["A01", "A02", "A05"]
    for variant in variants:
        assert latest(variant, verify(variant)) is None
    with pytest.raises(ValueError):
        score(baseline, KEY, [variants[0], variants[0]])


def test_reject_invalid_comparisons_and_modified_outputs(tmp_path):
    baseline, incomplete = tmp_path / "baseline", tmp_path / "incomplete"
    reconstruct(CASE, baseline)
    reconstruct(CASE, incomplete, omit=["disk", "network"])
    with pytest.raises(ValueError, match="Comparison"):
        score(baseline, KEY, [incomplete])
    with pytest.raises(ValueError, match="Comparison"):
        score(baseline, KEY, [baseline])
    (baseline / "findings.json").write_bytes(b"[]")
    with pytest.raises(ValueError, match="findings.json"):
        score(baseline, KEY)
    assert not (baseline / "evaluations").exists()


def test_latest_rejects_modified_evaluation(tmp_path):
    run = tmp_path / "demo"
    meta = reconstruct(CASE, run)
    score(run, KEY)
    [evaluation] = (run / "evaluations").glob("*.json")
    evaluation.write_bytes(b"{}")
    with pytest.raises(ValueError, match="Evaluation"):
        latest(run, meta)


INTERVAL_HEADER = HEADER.rstrip() + ",end_utc\n"
INTERVAL_ROW = ROW.rstrip() + ",2026-11-12T09:12:49.500000Z\n"


def test_interval_header_defines_mode_including_empty_key():
    result = evaluate([], parse_truth(INTERVAL_HEADER.encode()))
    assert result["timing"] == "interval" and result["total"] == 0
    assert result["same_second"] is result["recovery"] is result["tolerance_seconds"] is None
    assert "timing" not in evaluate([], parse_truth(HEADER.encode()))


@pytest.mark.parametrize("end", [
    "", "2026-11-12T09:12:49", "2026-11-12T09:12Z", "2026-11-12T09:12:48.1234567Z",
    "2026-11-12T09:12:47.999999Z", "2026-11-12T10:12:47+01:00",
])
def test_interval_end_required_with_valid_chronology_and_precision(end):
    with pytest.raises(ValueError):
        parse_truth((INTERVAL_HEADER + ROW.rstrip() + "," + end + "\n").encode())


@pytest.mark.parametrize("when,matched", [
    ("09:12:48.099999", 0), ("09:12:48.100000", 1), ("09:12:48.900000", 1),
    ("09:12:49.500000", 1), ("09:12:49.500001", 0),
])
def test_interval_matching_is_inclusive_without_tolerance(when, matched):
    truth = [reference(utc="2026-11-12T10:12:48.100000+01:00", end_utc="2026-11-12T09:12:49.500000Z")]
    result = evaluate([prediction(utc="2026-11-12T" + when + "Z")], truth)
    assert result["matched"] == matched
    assert result["timing"] == "interval"
    assert result["same_second"] is result["recovery"] is result["tolerance_seconds"] is None
    if matched:
        assert result["matches"] == [{
            "action_id": "A1", "finding_id": "F1", "delta_seconds": None,
            "start_utc": "2026-11-12T09:12:48.100000Z", "end_utc": "2026-11-12T09:12:49.500000Z",
        }]
    else:
        assert result["missed"] == ["A1"] and result["false_positives"] == ["F1"]


def test_inclusive_overlap_rejected_only_within_identity():
    touching = "A2,file_save,WS01,FS01,forecast.xlsx,2026-11-12T10:12:49.500000+01:00,2026-11-12T09:12:50Z\n"
    with pytest.raises(ValueError, match="Overlapping"):
        parse_truth((INTERVAL_HEADER + touching + INTERVAL_ROW).encode())
    distinct = parse_truth((INTERVAL_HEADER + touching.replace("WS01", "WS02") + INTERVAL_ROW).encode())
    assert len(distinct) == 2
    with pytest.raises(ValueError, match="Interval bounds"):
        evaluate([], [reference("A0"), *distinct])


def test_disjoint_intervals_match_once_earliest_then_by_id():
    truth = [
        reference("A1", end_utc="2026-11-12T09:12:49.500000Z"),
        reference("A2", utc="2026-11-12T09:12:49.500001Z", end_utc="2026-11-12T09:12:49.500001Z"),
    ]
    rows = [prediction("F3"), prediction("F2"), prediction("F1", utc="2026-11-12T09:12:49Z"),
            prediction("F4", utc="2026-11-12T09:12:49.500001Z"),
            prediction("F5", assessment="unresolved"), prediction("F6", precision="minute"),
            prediction("F7", host="OTHER"), prediction("F8", utc=None)]
    result = evaluate(rows, truth)
    assert result == evaluate(rows[::-1], truth[::-1])
    assert [m["finding_id"] for m in result["matches"]] == ["F2", "F4"]
    assert result["ties"] == [{"action_id": "A1", "finding_ids": ["F2", "F3", "F1"]}]
    assert result["unresolved"] == ["F5"]
    assert result["false_positives"] == ["F1", "F3", "F6", "F7", "F8"]
    assert result["precision"] == pytest.approx(2 / 7)


def test_interval_score_persisted_and_ablated_without_exact_times(tmp_path):
    run, reduced = tmp_path / "full", tmp_path / "reduced"
    meta = reconstruct(CASE, run)
    reconstruct(CASE, reduced, omit=["disk"])
    key = tmp_path / "windows.csv"
    key.write_text(INTERVAL_HEADER + INTERVAL_ROW.replace("forecast", "Forecast"), encoding="utf-8")
    result = score(run, key, [reduced])
    assert result == latest(run, meta)
    assert result["timing"] == "interval" and result["matched"] == 1
    assert result["same_second"] is result["recovery"] is result["tolerance_seconds"] is None
    [comparison] = result["comparisons"]
    assert comparison["same_second"] is None and comparison["lost_actions"] == ["A1"]
