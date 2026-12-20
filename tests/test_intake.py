"""Sanitized records exercising the intake boundary in isolation."""

import csv
import hashlib
import io
import json

import pytest

from revenant import intake


ROW = {"timestamp": "2026-09-08T00:00:00+05:30", "kind": "annotation",
       "object": "Forecast.xlsx", "details": {"record_id": 12}}


def jsonl(*rows):
    return b"".join((json.dumps(row) + "\n").encode() for row in rows)


def evidence(root, data, key="E01", **changes):
    file = root / f"{key}.txt"
    file.write_bytes(data)
    return {
        "evidence_id": key, "host": "WS01", "source": "windows", "path": file.name,
        "size_bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
        "collected_at": "2026-09-10T09:00:00Z", "collector": "Lab", **changes,
    }


def manifest(root, *items):
    path = root / "manifest.json"
    path.write_text(json.dumps({"case_id": "C1", "title": "Demo", "evidence": items}),
                    encoding="utf-8")
    return path


def test_verify_entire_case_before_parsing(tmp_path, monkeypatch):
    first = evidence(tmp_path, b"not JSON")
    second = evidence(tmp_path, b"abc", "E02")
    path = manifest(tmp_path, first, second)
    (tmp_path / second["path"]).write_bytes(b"abd")
    monkeypatch.setattr(intake, "records", lambda *_: pytest.fail("parsed before verification"))
    with pytest.raises(ValueError, match="E02: SHA-256 mismatch"):
        intake.load_case(path)


def test_flow_host_assignments_follow_corrected_time_and_precision(tmp_path):
    assignments = [
        {"address": "192.0.2.1", "host": "A", "start": "1970-01-01T00:00:00Z",
         "end": "1970-01-01T00:00:03.500Z"},
        {"address": "192.0.2.1", "host": "B", "start": "1970-01-01T00:00:03.500Z",
         "end": "1970-01-01T00:00:06Z"},
    ]
    blob = jsonl(*({"uid": str(i), "ts": ts, "id.orig_h": "192.0.2.1", "id.resp_h": "redacted"}
                   for i, ts in enumerate(["1", "2", "2.499", "2.500", "5"])))
    item = evidence(tmp_path, blob, profile="flow", source="network", clock_offset_ms=1000,
                    address_history=assignments)
    case = intake.load_case(manifest(tmp_path, item))
    assert not case["rejections"]
    assert [e["details"]["endpoint_hosts"]["origin"] for e in case["events"]] == ["A", None, "A", "B", None]
    assert all(e["host"] == "WS01" and e["kind"] == "flow" and
               e["details"]["endpoint_hosts"]["responder"] is None for e in case["events"])
    assignments[1]["start"] = "1970-01-01T00:00:03Z"
    with pytest.raises(ValueError, match="overlapping"):
        intake.load_case(manifest(tmp_path, item))


def test_omission_distinct_from_missing(tmp_path):
    primary = evidence(tmp_path, jsonl(ROW))
    extra = evidence(tmp_path, jsonl(ROW), "E02", source="memory", path="gone.txt")
    path = manifest(tmp_path, primary, extra)
    with pytest.raises(ValueError, match="E02: missing evidence"):
        intake.load_case(path)
    case = intake.load_case(path, {"memory"})
    assert [e["status"] for e in case["evidence"]] == ["verified", "omitted"]
    assert case["evidence"][1]["read"] == 0
    assert len(case["events"]) == 1
    with pytest.raises(ValueError, match="unknown omitted"):
        intake.load_case(path, {"memery"})


def test_duplicate_identifiers(tmp_path):
    item = evidence(tmp_path, jsonl(ROW))
    with pytest.raises(ValueError, match="duplicate evidence_id"):
        intake.load_case(manifest(tmp_path, item, item))


@pytest.mark.parametrize(("changes", "message"), [
    ({"path": "../outside.txt"}, "relative path"),
    ({"path": r"C:\absolute.txt"}, "relative path"),
    ({"path": r"\\server\share\file"}, "relative path"),
    ({"path": r"sub\..\file"}, "relative path"),
    ({"size_bytes": 0}, "size_bytes mismatch"),
    ({"clock_offset_ms": 0.5}, "clock_offset_ms"),
    ({"profile": "plaso"}, "profile incompatible"),
    ({"source": "none"}, "unknown source"),
    ({"format": "xml"}, "format"),
])
def test_invalid_manifest_is_fatal(tmp_path, changes, message):
    item = evidence(tmp_path, jsonl(ROW), **changes)
    with pytest.raises(ValueError, match=message):
        intake.load_case(manifest(tmp_path, item))


def test_time_correction_preserves_source_and_ids(tmp_path):
    data = jsonl(ROW, {**ROW, "timestamp": None},
                 {**ROW, "timestamp": "2026-09-07T00:01Z"},
                 {**ROW, "timestamp": "2026-09-07T00:01:00Z", "precision": "minute"})
    item = evidence(tmp_path, data, clock_offset_ms=150)
    path = manifest(tmp_path, item)
    events = intake.load_case(path)["events"]
    assert [e["precision"] for e in events] == ["minute", "minute", "second", "unknown"]
    assert events[2]["raw_time"] == ROW["timestamp"]
    assert events[2]["utc"] == "2026-09-07T18:30:00.150000Z"
    assert events[3]["utc"] is None and events[3]["locator"] == "line:2"
    ids = [e["event_id"] for e in events]
    assert ids[0] < ids[1]
    item["clock_offset_ms"] = -2000
    repeated = intake.load_case(manifest(tmp_path, item))
    assert [e["event_id"] for e in repeated["events"]] == ids
    assert (tmp_path / item["path"]).read_bytes() == data


def test_row_accounting_and_invalid_dates(tmp_path):
    data = b"\xef\xbb\xbf" + jsonl(
        ROW, {**ROW, "timestamp": "2026-02-30T00:00:00Z"},
        {**ROW, "timestamp": "2026-10-10T00:00:00+00:90"},
        {**ROW, "timestamp": "2026-10-10T00:00:00"},
        {**ROW, "precision": "microsecond"},
        {**ROW, "details": []},
    ) + b'\ninvalid\nnull\n{"kind":1,"kind":2}\n\xff\n'
    case = intake.load_case(manifest(tmp_path, evidence(tmp_path, data)))
    stats = case["evidence"][0]
    assert (stats["read"], stats["accepted"], stats["skipped"], stats["rejected"]) == (11, 1, 1, 9)
    assert stats["skip_reasons"] == {"blank": 1}
    assert len(case["rejections"]) == 9
    assert case["rejections"][-1]["locator"] == "line:11"
    assert all(r["reason"] and r["evidence_id"] == "E01" for r in case["rejections"])


def test_profile_exports_keep_native_fields_and_time_semantics(tmp_path):
    win = evidence(tmp_path, jsonl({"LogName": "Security", "TimeCreated": ROW["timestamp"],
                                   "MachineName": "WS01", "RecordId": 42}), profile="windows")
    fs = evidence(tmp_path, jsonl({"display_name": "a.txt", "timestamp": 1_234_567,
                                  "timestamp_desc": "Modification Time", "data_type": "fs:stat"}),
                  "E02", source="disk", profile="plaso")
    mem = evidence(tmp_path, b"PID,ImageFileName,CreateTime\n20,Demo.exe,1970-01-01T00:00:00Z\n",
                   "E03", source="memory", profile="volatility", snapshot_at="2025-11-21T00:00:00Z",
                   format="csv")
    net = evidence(tmp_path, jsonl({"uid": "F42", "ts": "100.045", "id.orig_h": "192.0.2.1",
                                   "id.resp_h": "192.0.2.2"}), "E04", source="network", profile="flow")
    case = intake.load_case(manifest(tmp_path, win, fs, mem, net))
    assert case["rejections"] == []
    disk, flow, snapshot, event = case["events"]
    assert disk["utc"] == "1970-01-01T00:00:01.234567Z"
    assert disk["time_meaning"] == "Modification Time"
    assert flow["utc"] == "1970-01-01T00:01:40.045000Z"
    assert flow["details"]["id.orig_h"] == "192.0.2.1"
    assert snapshot["utc"] == "2025-11-21T00:00:00.000000Z"
    assert snapshot["details"]["pid"] == 20 and snapshot["kind"] == "process_snapshot"
    assert snapshot["time_meaning"] == "snapshot"
    assert event["details"]["RecordId"] == 42 and event["object"] == "Security"


def test_csv_round_trip_including_multiline_and_invalid_row(tmp_path):
    stream = io.StringIO()
    writer = csv.writer(stream)
    writer.writerow(ROW.keys())
    writer.writerow([ROW["timestamp"], "note", "two\nlines", json.dumps(ROW["details"])])
    writer.writerow(["bad", "columns"])
    item = evidence(tmp_path, stream.getvalue().encode(), format="csv")
    case = intake.load_case(manifest(tmp_path, item))
    assert case["events"][0]["details"] == ROW["details"]
    assert case["events"][0]["locator"] == "line:3"
    assert case["rejections"][0]["locator"] == "line:4"


def test_coverage_is_distinct_from_omissions_and_never_filters_older_records(tmp_path):
    window = {"start": "2026-09-10T10:00:00+01:00", "end": "2026-09-10T09:01:00Z"}
    item = evidence(tmp_path, jsonl(ROW), collection_window=window)
    path = manifest(tmp_path, item)
    data = json.loads(path.read_text())
    gap = {"host": "WS01", "source": "memory", "reason": "No snapshot collected"}
    data["unavailable"] = [gap]
    path.write_text(json.dumps(data))
    case = intake.load_case(path)
    assert case["unavailable"] == [gap] and len(case["events"]) == 1
    assert "No snapshot collected" in case["limitations"][0]
    assert window["start"] in case["limitations"][1]
    gap["source"] = "windows"
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="contradictory"):
        intake.load_case(path, {"windows"})
    window["end"] = "2026-09-10T08:59:00Z"
    with pytest.raises(ValueError, match="ends before"):
        intake.load_case(manifest(tmp_path, item))


def test_program_inventory_never_becomes_execution(tmp_path):
    from revenant.pipeline import read, reconstruct
    from revenant.store import query

    rows = jsonl(*({"timestamp": 1000000, "display_name": "editor.exe", "artifact_type": kind,
                    "timestamp_desc": "Registry entry updated"} for kind in ("Amcache", "Shimcache")))
    item = evidence(tmp_path, rows, profile="plaso", source="disk")
    out = tmp_path / "run"
    reconstruct(manifest(tmp_path, item), out, launch_rule="intent-1")
    assert {r["kind"] for r in query(out)["items"]} == {"amcache_inventory", "shimcache_inventory"}
    assert read(out / "findings.json") == []


def test_channel_record_id_reuse_on_different_hosts(tmp_path):
    items = []
    for host, channel in (("WS01", "Security"), ("WS02", "Security"),
                          ("WS03", "Microsoft-Windows-PowerShell/Operational")):
        row = {"LogName": channel, "MachineName": host, "RecordId": 42, "TimeCreated": ROW["timestamp"]}
        items.append(evidence(tmp_path, jsonl(row), host + "-log", host=host, profile="windows"))
    case = intake.load_case(manifest(tmp_path, *items))
    assert not case["rejections"]
    assert len({r["event_id"] for r in case["events"]}) == 3
    assert {r["host"] for r in case["events"]} == {"WS01", "WS02", "WS03"}
    assert all(r["details"]["RecordId"] == 42 and r["locator"] == "line:1" for r in case["events"])
