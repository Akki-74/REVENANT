"""Exercise column binding and transaction boundaries on disk."""

import hashlib
import json
from pathlib import Path

import duckdb
import pytest

from revenant import store
from revenant.intake import load_case


def event(i):
    return {
        "event_id": f"ev-{i:06d}", "host": "WORKSTATION", "source": "windows",
        "kind": "document_open", "object": "report '01'.csv", "evidence_id": "E1",
        "locator": f"line:{i + 1}", "utc": "2026-11-01T00:00:00.125000Z",
        "raw_time": 1700000000.125, "precision": "millisecond", "time_meaning": "action",
        "clock_offset_ms": -123, "details": {"i": i, "nested": ["café", None, True, 2**63]},
    }


def test_bulk_roundtrip_including_nulls_and_conflicts(tmp_path):
    events = [event(i) for i in range(3000)]
    events[-1].update(utc=None, raw_time=None, precision="unknown")
    events[0]["raw_time"] = "2026-11-01T00:00:00.248Z"
    findings = [{"finding_id": "F1", "assessment": "unresolved",
                 "event_ids": [e["event_id"] for e in events[:-1]],
                 "conflicts": [events[-1]["event_id"]]}]
    store.build_db(tmp_path, events, findings)
    result = store.query(tmp_path, assessment="unresolved")
    assert result["total"] == len(events)
    assert result["items"] == events
    with duckdb.connect(str(tmp_path / "case.duckdb"), read_only=True) as db:
        counts = db.execute("SELECT relation, count(*) FROM citations GROUP BY relation")
        assert dict(counts.fetchall()) == {"event_ids": 2999, "conflicts": 1}
        assert db.execute("SELECT raw_time FROM events WHERE utc IS NULL").fetchone() == ("null",)
        stored = db.execute("SELECT details FROM read_parquet(?) WHERE event_id = ?",
                            [str(tmp_path / "events.parquet"), events[0]["event_id"]])
        assert stored.fetchone() == (store.canonical(events[0]["details"]),)


def test_failed_citation_rolls_back_prior_batches_and_schema(tmp_path):
    event_ids = [event(i) for i in range(3)]
    broken = [{"finding_id": "F1", "assessment": "unresolved",
               "event_ids": [row["event_id"] for row in event_ids],
               "conflicts": ["no-such-event"]}]
    with pytest.raises(duckdb.ConstraintException):
        store.build_db(tmp_path, event_ids, broken)
    with duckdb.connect(str(tmp_path / "case.duckdb"), read_only=True) as db:
        assert db.execute("SHOW TABLES").fetchall() == []
    assert not (tmp_path / "events.parquet").exists()
    store.build_db(tmp_path, event_ids, [])
    assert store.query(tmp_path)["total"] == 3


def test_serialization_error_rolls_back_even_after_first_batch(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "_BATCH_SIZE", 1)
    invalid = event(2)
    invalid["details"]["bad"] = float("nan")
    with pytest.raises(ValueError):
        store.build_db(tmp_path, [event(1), invalid], [])
    assert not (tmp_path / "events.parquet").exists()
    store.build_db(tmp_path, [event(1)], [])
    assert store.query(tmp_path)["items"] == [event(1)]


def test_reexport_matches_published_demo_timeline(tmp_path):
    demo = Path(__file__).resolve().parents[1] / "fixtures" / "demo"
    events = load_case(demo / "manifest.json")["events"]
    store.build_db(tmp_path, events, [])
    export = store.csv_text(store.query(tmp_path)["items"]).encode()
    expected = json.loads((demo / "expected.json").read_text(encoding="utf-8"))
    assert hashlib.sha256(export).hexdigest() == expected["timeline.csv"]
