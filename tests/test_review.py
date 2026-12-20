"""The standalone report must never repair or change the run it reviews."""

import json
from pathlib import Path
import shutil

import pytest

from revenant import review as reports
from revenant.pipeline import digest, fingerprint, read, reconstruct
from revenant.scoring import score


ROOT = Path(__file__).resolve().parents[1]
CASE = ROOT / "fixtures/demo/manifest.json"
KEY = ROOT / "validation/demo/actions.csv"


def test_review_tracks_matches_omissions_and_every_input_citation(tmp_path):
    full, reduced, out = tmp_path / "full", tmp_path / "reduced", tmp_path / "report.md"
    meta = reconstruct(CASE, full)
    reconstruct(CASE, reduced, ["disk"])
    result = score(full, KEY, [reduced])
    before = {p: digest(p) for p in full.rglob("*") if p.is_file()}
    assert reports.review(full, out) == {"findings": 5, "citations": 10, "scored": True}
    text = out.read_text(encoding="utf-8")
    for phrase in ("Finding traceability 100.00%", "5/5 matched", "Same-second recovery 100.00%",
                   "ATT&CK coverage · N/A", "Without disk", "Lost actions · A04",
                   "Unresolved claims · file_save (Forecast.xlsx)", "Matched action A04",
                   "EV-02 · disk.jsonl · line:2", "EV-02 · disk.jsonl · line:3",
                   "-2000 ms", meta["config_sha256"], meta["outputs"]["timeline.csv"],
                   meta["outputs"]["findings.json"], fingerprint(result), digest(KEY)):
        assert phrase in text
    for finding in read(full / "findings.json"):
        assert finding["finding_id"] in text
        assert all(event in text for event in finding["event_ids"])
    with pytest.raises(FileExistsError):
        reports.review(full, out)
    with pytest.raises(ValueError, match="outside"):
        reports.review(full, full / "copy.md")
    assert out.read_text(encoding="utf-8") == text
    assert before == {p: digest(p) for p in full.rglob("*") if p.is_file()}


def test_conflict_uses_upstream_and_projected_locations(tmp_path):
    case = shutil.copytree(CASE.parent, tmp_path / "case")
    source = case / "memory.jsonl"
    rows = [json.loads(line) for line in source.read_text().splitlines()]
    rows[0]["object"] = "<Other> | image"
    rows[0]["details"].update(input_key="pslist", source_locator="line:25")
    source.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    manifest = case / CASE.name
    raw = read(manifest)
    memory = next(e for e in raw["evidence"] if e["source"] == "memory")
    memory.update(sha256=digest(source), size_bytes=source.stat().st_size)
    manifest.write_text(json.dumps(raw), encoding="utf-8")
    run, out = tmp_path / "run", tmp_path / "review.md"
    reconstruct(manifest, run, ["network"])
    assert not reports.review(run, out)["scored"]
    text = out.read_text(encoding="utf-8")
    assert "Not evaluated" in text and "Excluded sources · network" in text
    assert "Conflict · EV-03 · memory.jsonl · line:1 · pslist line:25" in text
    assert r"&lt;Other&gt; \| image" in text


def test_empty_run_and_interval_score_do_not_claim_exact_times(tmp_path):
    run = tmp_path / "empty"
    reconstruct(CASE, run, ["disk", "network", "windows", "memory"])
    key = tmp_path / "intervals.csv"
    key.write_text("action_id,action,host,peer,object,utc,end_utc,technique\n"
                   "A1,document_open,WS01,,Forecast.xlsx,2026-11-12T09:12:00Z,2026-11-12T09:12:40Z,example\n")
    score(run, key)
    out = tmp_path / "empty.md"
    assert reports.review(run, out, truth=key) == {"scored": True, "findings": 0, "citations": 0}
    text = out.read_text(encoding="utf-8")
    assert "Same-second recovery is unmeasured" in text and "Precision N/A" in text
    assert "Finding traceability N/A" in text and "Missed actions · A1" in text
    assert "Unsupported techniques · example" in text
    assert "| example | A1 | Unsupported |" in text


def test_reviewer_rechecks_truth_and_rejects_changed_scores(tmp_path, monkeypatch):
    run = tmp_path / "full"
    reconstruct(CASE, run)
    saved = score(run, KEY)
    out = tmp_path / "checked.md"
    reports.review(run, out, truth=KEY)
    assert "Coverage is unmeasured" in out.read_text(encoding="utf-8")
    with pytest.raises(ValueError, match="Reference file"):
        reports.review(run, tmp_path / "bad.md", truth=out)
    saved["precision"] = 0
    monkeypatch.setattr(reports, "latest", lambda *_: saved)
    with pytest.raises(ValueError, match="recomputed"):
        reports.review(run, tmp_path / "bad.md", truth=KEY)
    assert not (tmp_path / "bad.md").exists()


def test_coverage_links_only_cited_matches_with_the_same_reference_label(tmp_path):
    from revenant.scoring import evaluate, parse_truth
    key = tmp_path / "labeled.csv"
    key.write_text("action_id,action,host,peer,object,utc,technique\n"
                   "A01,document_open,WS01,,Example,2026-01-01T00:00:00Z,example\n")
    finding = {"finding_id": "f-example", "action": "document_open", "host": "WS01", "peer": "",
               "object": "Example", "utc": "2026-01-01T00:00:00Z", "precision": "second",
               "assessment": "single-source", "event_ids": ["ev-example"]}
    for label in ("example", "other"):
        finding["technique"] = label
        saved = evaluate([finding], parse_truth(key.read_bytes()))
        saved["truth_sha256"] = digest(key)
        matrix = "\n".join(reports._recheck(key, [finding], saved))
        assert ("[f-example](#f-example)" in matrix) == (label == "example")
        assert ("| Unsupported |" in matrix) == (label == "other")


@pytest.mark.parametrize("damage", ["run", "score", "wrong_run", "unknown_match", "orphan", "conflict"])
def test_invalid_review_never_publishes_a_report(tmp_path, monkeypatch, damage):
    run, out = tmp_path / "run", tmp_path / "review.md"
    reconstruct(CASE, run)
    result = score(run, KEY)
    if damage == "run":
        (run / "summary.md").write_text("changed")
    elif damage == "score":
        path = next((run / "evaluations").glob("*.json"))
        path.write_text("{}")
    elif damage in ("wrong_run", "unknown_match"):
        if damage == "wrong_run":
            result["run_id"] = "other"
        else:
            result["matches"][0]["finding_id"] = "missing"
        monkeypatch.setattr(reports, "latest", lambda *_: result)
    else:
        findings = read(run / "findings.json")
        if damage == "orphan":
            findings[0]["event_ids"] = []
        else:
            findings[0]["conflicts"] = ["missing"]
        monkeypatch.setattr(reports, "read", lambda *_: findings)
    with pytest.raises(ValueError):
        reports.review(run, out)
    assert not out.exists()
