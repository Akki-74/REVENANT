"""Manifest-declared transfers stay separate from the handling witnessed locally."""

import json
from pathlib import Path
import shutil

import pytest

from revenant import intake, pipeline
from revenant.review import review


DEMO = Path(__file__).resolve().parents[1] / "fixtures/demo"
FIRST = {"from": "LAB-1", "to": "STORE-2", "at": "2005-01-01T12:01:00Z"}
LAST = {"from": "STORE-2", "to": "REVIEW-3", "at": "2005-01-01T12:03:00+00:00",
        "note": "Checked sealed copy"}


def case(tmp_path, transfers):
    path = shutil.copytree(DEMO, tmp_path / "case") / "manifest.json"
    manifest = pipeline.read(path)
    windows, disk = manifest["evidence"][:2]
    windows.update(collected_at="2005-01-01T17:30:00+05:30", transfers=transfers)
    disk.update(collected_at="2005-01-01T12:00:00Z", transfers=[dict(FIRST, at="2005-01-01T12:02:00Z")])
    path.write_text(json.dumps(manifest), encoding="utf-8")
    return path


def test_transfer_order_binding_omissions_and_review(tmp_path):
    run, report = tmp_path / "run", tmp_path / "report.md"
    meta = pipeline.reconstruct(case(tmp_path, [FIRST, LAST]), run, omit=["disk"])
    assert pipeline.verify(run)["evidence"][0]["transfers"] == [FIRST, LAST]
    rows = [json.loads(line) for line in (run / "custody.jsonl").read_text().splitlines()]
    assert [r["stage"] for r in rows[:4]] == ["transfer"] * 3 + ["manifest_received"]
    assert [r["evidence_id"] for r in rows[:3]] == ["EV-01", "EV-02", "EV-01"]
    assert {k: rows[2][k] for k in LAST} == LAST
    assert rows[1]["sha256"] == meta["evidence"][1]["sha256"]
    assert [r["stage"] for r in rows if r["evidence_id"] == "EV-02"] == [
        "transfer", "manifest_received", "verification"]
    previous = None
    for row in rows:
        assert row["previous"] == previous
        previous = row.pop("entry_sha256")
        assert previous == pipeline.fingerprint(row)
    review(run, report)
    text = report.read_text(encoding="utf-8")
    assert "EV-01 · STORE-2 → REVIEW-3 · Checked sealed copy" in text
    assert "EV-02 · LAB-1 → STORE-2" in text
    assert text.index("Prior transfers") < text.index("Local handling")


def test_no_transfers_added_and_observations_unchanged(tmp_path):
    run = tmp_path / "plain"
    plain = pipeline.reconstruct(DEMO / "manifest.json", run)
    assert all("transfers" not in item for item in plain["evidence"])
    report = tmp_path / "plain.md"
    review(run, report)
    assert "No prior transfers declared" in report.read_text(encoding="utf-8")
    declared = pipeline.reconstruct(case(tmp_path, [FIRST]), tmp_path / "declared")
    for key in ("timeline.csv", "findings.json"):
        assert plain["outputs"][key] == declared["outputs"][key]


@pytest.mark.parametrize("history", [
    None, {}, [None], [{"from": "LAB-1", "to": "STORE-2"}], [dict(FIRST, to="lab-1")],
    [dict(FIRST, to="someone@example.invalid")], [dict(FIRST, stage="analysis")],
    [dict(FIRST, at="2005-01-01T11:59:59Z")], [dict(FIRST, at="2005-01-01T12:01:00+01:00")],
    [dict(FIRST, at="2005-01-01T12:01:00")], [dict(FIRST, note="a\nb")],
    [dict(FIRST, note="x" * 241)], [FIRST, dict(LAST, at="2005-01-01T12:00:30Z")],
    [FIRST, dict(LAST, **{"from": "UNKNOWN"})],
])
def test_invalid_history_rejected_before_parsing_even_if_omitted(tmp_path, history, monkeypatch):
    monkeypatch.setattr(intake, "records", lambda *_: pytest.fail("premature parse"))
    with pytest.raises(ValueError, match="EV-01"):
        intake.load_case(case(tmp_path, history), {"windows"})


def test_future_transfer_never_publishes_run(tmp_path):
    run = tmp_path / "run"
    with pytest.raises(ValueError, match="transfer follows local receipt"):
        pipeline.reconstruct(case(tmp_path, [dict(FIRST, at="9999-01-01T00:00:00Z")]), run)
    assert not run.exists()


def test_review_must_reconcile_transfers_with_manifest(tmp_path, monkeypatch):
    run, out = tmp_path / "run", tmp_path / "report.md"
    meta = pipeline.reconstruct(case(tmp_path, [FIRST]), run)
    meta["evidence"][0]["transfers"] = []
    monkeypatch.setattr("revenant.review.verify", lambda _: meta)
    with pytest.raises(ValueError, match="Custody entries disagree"):
        review(run, out)
    assert not out.exists()
