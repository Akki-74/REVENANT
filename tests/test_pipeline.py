"""End-to-end checks against the public case, using isolated output directories."""

import csv
import hashlib
import json
import shutil
from pathlib import Path

import duckdb
import pytest

from revenant import pipeline, store


DEMO = Path(__file__).resolve().parents[1] / "fixtures" / "demo" / "manifest.json"


def _read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def _lines(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def _sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture(scope="module")
def baseline(tmp_path_factory):
    root = tmp_path_factory.mktemp("baseline") / "run"
    pipeline.reconstruct(DEMO, root)
    return root


def test_a1_save_has_distinct_traceable_observations(baseline):
    meta = pipeline.verify(baseline)
    events = store.query(baseline)["items"]
    findings = _read(baseline / "findings.json")
    by_id = {item["event_id"]: item for item in events}
    originals = {item["evidence_id"]: _lines(DEMO.parent / item["path"])
                 for item in meta["evidence"]}
    assert len(by_id) == len(events) == meta["event_count"]
    assert len(findings) == meta["finding_count"]
    assert all(item["status"] == "verified" for item in meta["evidence"])
    assert not (baseline / "rejections.jsonl").read_bytes()
    summary = (baseline / "summary.md").read_text(encoding="utf-8")
    assert meta["run_id"] in summary
    for finding in findings:
        assert finding["event_ids"]
        for event_id in finding["event_ids"] + finding["conflicts"]:
            event = by_id[event_id]
            line = int(event["locator"].removeprefix("line:"))
            record = originals[event["evidence_id"]][line - 1]
            assert event["raw_time"] == record["timestamp"]
            assert event["object"] == record["object"]
            assert event["details"] == record["details"]
            assert f"{event['evidence_id']} {event['locator']}" in summary
    save, = [finding for finding in findings if finding["action"] == "file_save"]
    assert (save["host"], save["peer"], save["object"]) == ("WS01", "FS01", "Forecast.xlsx")
    assert save["assessment"] == "corroborated"
    support = [by_id[key] for key in save["event_ids"]]
    assert {item["source"] for item in support} == {"network", "windows", "disk"}
    writes = [row for row in support if row["kind"] == "file_write"]
    assert len(writes) == 2 and writes[0]["locator"] != writes[1]["locator"]
    assert all(row["clock_offset_ms"] == -2000 for row in writes)
    assert save["utc"] == "2026-11-12T09:12:48.180000Z"


def test_a2_input_change_aborts_and_preserves_previous_run(tmp_path):
    sample = shutil.copytree(DEMO.parent, tmp_path / "copy")
    manifest = sample / DEMO.name
    first = tmp_path / "first"
    meta = pipeline.reconstruct(manifest, first)
    source = sample / "disk.jsonl"
    source.write_bytes(source.read_bytes().replace(b"Forecast", b"Xorecast", 1))
    with pytest.raises(ValueError, match="EV-02: SHA-256 mismatch"):
        pipeline.reconstruct(manifest, tmp_path / "second")
    assert not (tmp_path / "second").exists()
    assert pipeline.verify(first) == meta


def test_a4_omission_changes_conclusion_without_touching_baseline(baseline, tmp_path):
    before = pipeline.verify(baseline)
    out = tmp_path / "omit"
    meta = pipeline.reconstruct(DEMO, out, omit=("disk",))
    assert meta["omitted"] == ["disk"]
    omitted, = [item for item in meta["evidence"] if item["status"] == "omitted"]
    assert omitted["source"] == "disk" and omitted["read"] == 0
    assert store.query(out, source="disk")["total"] == 0
    save, = [f for f in _read(out / "findings.json") if f["action"] == "file_save"]
    assert save["assessment"] == "unresolved"
    unresolved = store.query(out, assessment="unresolved")["items"]
    assert {e["kind"] for e in unresolved} == {"save_request", "connection"}
    assert set(save["event_ids"]) == {e["event_id"] for e in unresolved}
    stages = [e["stage"] for e in _lines(out / "custody.jsonl")
              if e["evidence_id"] == omitted["evidence_id"]]
    assert stages == ["manifest_received", "verification"]
    assert pipeline.verify(baseline) == before


def test_storage_exports_and_pagination_share_order_and_filters(baseline):
    rows = store.query(baseline)["items"]
    ids = [row["event_id"] for row in rows]
    assert rows[-1]["utc"] is None
    assert (baseline / "timeline.csv").read_bytes() == store.csv_text(rows).encode("utf-8")
    with duckdb.connect() as db:
        parquet = db.execute("SELECT event_id FROM read_parquet(?)",
                             [str(baseline / "events.parquet")]).fetchall()
    assert [key for key, in parquet] == ids

    filters = dict(host="FS01", source="disk", q="FORECAST", assessment="corroborated",
                   start="2026-11-12T09:12:48.180Z", end="2026-11-12T14:42:48.180+05:30")
    page1 = store.query(baseline, **filters, limit=1)
    page2 = store.query(baseline, **filters, limit=1, offset=1)
    assert page1["total"] == page2["total"] == 2
    selected = page1["items"] + page2["items"]
    assert selected == [row for row in rows if row["kind"] == "file_write"]
    exported = store.csv_text(store.query(baseline, **filters)["items"])
    assert [r["event_id"] for r in csv.DictReader(exported.splitlines())] == [
        event["event_id"] for event in selected
    ]
    assert store.query(baseline, event_id=ids[-1])["items"] == [rows[-1]]
    assert not store.query(baseline, q="No such object")["total"]
    with pytest.raises(ValueError, match="Start must precede end"):
        store.query(baseline, start="2026-01-02", end="2026-01-01")


def test_independent_custody_chain_and_output_checksums(baseline):
    meta = pipeline.verify(baseline)
    assert meta["outputs"] == {filename: _sha(baseline / filename) for filename in pipeline.OUTPUTS}
    evidence = {item["evidence_id"]: item for item in meta["evidence"]}
    entries = _lines(baseline / "custody.jsonl")
    previous = None
    for entry in entries:
        assert entry["previous"] == previous
        assert entry["run_id"] == meta["run_id"]
        assert entry["sha256"] == evidence[entry["evidence_id"]]["sha256"]
        previous = entry.pop("entry_sha256")
        payload = json.dumps(entry, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        assert previous == hashlib.sha256(payload.encode("utf-8")).hexdigest()
    for key in evidence:
        assert [e["stage"] for e in entries if e["evidence_id"] == key] == [
            "manifest_received", "verification", "analysis"
        ]


@pytest.mark.parametrize("filename", ["timeline.csv", "case.duckdb", "custody.jsonl", "findings.json"])
def test_tampered_output_fails_verification(tmp_path, baseline, filename):
    copy = shutil.copytree(baseline, tmp_path / "modified")
    with (copy / filename).open("ab") as stream:
        stream.write(b"x")
    with pytest.raises(ValueError, match=filename):
        pipeline.verify(copy)


def test_tampered_manifest_fails_verification(tmp_path, baseline):
    copy = shutil.copytree(baseline, tmp_path / "modified")
    path = copy / "run-manifest.json"
    content = _read(path)
    content["title"] = "changed"
    path.write_text(json.dumps(content), encoding="utf-8")
    with pytest.raises(ValueError, match="manifest checksum"):
        pipeline.verify(copy)


def test_repeat_run_no_clobber_and_canonical_hashes(tmp_path, baseline):
    out = tmp_path / "repeat"
    first = pipeline.verify(baseline)
    second = pipeline.reconstruct(DEMO, out)
    assert first["run_id"] != second["run_id"]
    assert first["config_sha256"] == second["config_sha256"]
    for filename in ("timeline.csv", "findings.json"):
        assert first["outputs"][filename] == second["outputs"][filename]
    with pytest.raises(ValueError, match="already exists"):
        pipeline.reconstruct(DEMO, out, omit=("network",))
    assert pipeline.verify(out) == second


def test_interrupted_export_leaves_no_partial_run(tmp_path, monkeypatch):
    def interrupted(*args):
        raise OSError("simulated failed report write")

    monkeypatch.setattr(pipeline, "summary", interrupted)
    with pytest.raises(OSError, match="simulated failed report"):
        pipeline.reconstruct(DEMO, tmp_path / "interrupted")
    assert list(tmp_path.iterdir()) == []


def test_verified_case_with_no_usable_rows_reports_gaps(tmp_path):
    sample = shutil.copytree(DEMO.parent, tmp_path / "copy")
    manifest = sample / DEMO.name
    data = _read(manifest)
    item = data["evidence"][0]
    data["evidence"] = [item]
    source = sample / item["path"]
    source.write_bytes(b"\n" + b'{"timestamp":"invalid","kind":"note","object":"report"}\n')
    item.update(sha256=_sha(source), size_bytes=source.stat().st_size)
    manifest.write_text(json.dumps(data), encoding="utf-8")
    out = tmp_path / "empty"
    pipeline.reconstruct(manifest, out)
    meta = pipeline.verify(out)
    assert meta["event_count"] == meta["finding_count"] == 0
    assert meta["first_utc"] is None and meta["last_utc"] is None
    stats, = meta["evidence"]
    assert (stats["read"], stats["skipped"], stats["rejected"]) == (2, 1, 1)
    rejection, = _lines(out / "rejections.jsonl")
    assert rejection["evidence_id"] == item["evidence_id"]
    assert rejection["locator"] == "line:2" and rejection["reason"]
    assert store.query(out) == {"items": [], "total": 0}
    assert len((out / "timeline.csv").read_text(encoding="utf-8").splitlines()) == 1
