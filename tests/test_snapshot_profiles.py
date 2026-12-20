"""Additional memory projections describe state and never establish actions."""

import csv
import io
import json

import pytest

from revenant.adapters import adapt
from revenant.intake import load_case
from revenant.pipeline import digest, read, reconstruct
from revenant.store import query


ROWS = [
    ("thread", {"TID": 9}, "thread_snapshot", "Thread 9"),
    ("region", {"RegionId": "REGION-2", "Size": 4096}, "memory_region_snapshot", "REGION-2"),
    ("module", {"Name": "Editor.dll", "Size": 8192}, "module_snapshot", "Editor.dll"),
    ("connection", {"Proto": "TCP", "LocalAlias": "CLIENT", "RemoteAlias": "SERVER",
                    "State": "ESTABLISHED"}, "connection_snapshot", "TCP CLIENT → SERVER"),
]


def _evidence(folder, profile, row, fmt="jsonl", **options):
    file = folder / f"{profile}.{fmt}"
    if fmt == "csv":
        stream = io.StringIO()
        writer = csv.DictWriter(stream, fieldnames=row)
        writer.writeheader()
        writer.writerow(row)
        file.write_bytes(stream.getvalue().encode())
    else:
        file.write_bytes((json.dumps(row) + "\n").encode())
    return {"evidence_id": f"MEM-{profile}", "source": "memory", "host": "WS01",
            "collector": "Demo", "collected_at": "2026-02-04T12:00:00Z",
            "path": file.name, "size_bytes": file.stat().st_size, "sha256": digest(file),
            "format": fmt, "profile": "volatility_" + profile, **options}


def _manifest(folder, evidence):
    path = folder / "manifest.json"
    path.write_text(json.dumps({"title": "Snapshot", "case_id": "TEST", "evidence": evidence}))
    return path


@pytest.mark.parametrize("fmt", ["csv", "jsonl"])
@pytest.mark.parametrize("profile,fields,kind,name", ROWS)
def test_snapshot_time_identity_and_original_fields(tmp_path, fmt, profile, fields, kind, name):
    row = {"PID": 33, "CreateTime": "2026-01-09T06:40:00Z", **fields}
    item = _evidence(tmp_path, profile, row, fmt, image_id="RAM-01",
                     snapshot_at="2026-02-03T13:00:00+01:00", clock_offset_ms=-1500)
    case = load_case(_manifest(tmp_path, [item]))
    assert not case["rejections"]
    event, = case["events"]
    assert (event["kind"], event["object"], event["time_meaning"]) == (kind, name, "snapshot")
    assert event["raw_time"] == item["snapshot_at"]
    assert event["utc"] == "2026-02-03T11:59:58.500000Z"
    assert event["locator"] == ("line:2" if fmt == "csv" else "line:1")
    details = event["details"]
    assert details["pid"] == 33 and details["image_id"] == "RAM-01"
    for field, value in row.items():
        assert details[field] == (str(value) if fmt == "csv" else value)


def test_undated_inventory_does_not_become_actions(tmp_path):
    evidence = [_evidence(tmp_path, profile, {"PID": 14, "LoadTime": "2025-02-03T12:00:00Z", **fields})
                for profile, fields, _, _ in ROWS]
    run = tmp_path / "run"
    meta = reconstruct(_manifest(tmp_path, evidence), run)
    assert meta["event_count"] == 4 and meta["first_utc"] is None
    assert read(run / "findings.json") == []
    for item in query(run)["items"]:
        assert item["utc"] is item["raw_time"] is None
        assert item["details"]["image_id"] == item["evidence_id"]
        assert item["details"]["LoadTime"] == "2025-02-03T12:00:00Z"


@pytest.mark.parametrize("profile,row", [
    ("thread", {"PID": True, "TID": 8}),
    ("thread", {"PID": 1, "TID": -1}),
    ("thread", {"PID": 1, "TID": 2**32}),
    ("module", {"PID": 1, "Name": "folder/Editor.dll"}),
    ("module", {"PID": 1, "Name": "Editor.dll", "LoadTime": {}}),
    ("region", {"PID": 1, "RegionId": "R1", "Size": 0}),
    ("region", {"PID": 1, "Size": 8192}),
    ("connection", {"PID": 1, "Proto": "TCP", "LocalAlias": "WS01"}),
    ("connection", {"PID": 1, "Proto": "TCP", "LocalAlias": "WS01", "RemoteAlias": "192.0.2.10"}),
    ("connection", {"PID": 1, "Proto": "UDP", "LocalAlias": "WS01", "RemoteAlias": "WS02", "extra": 1}),
])
def test_unsupported_rows_have_rejection_locations(tmp_path, profile, row):
    item = _evidence(tmp_path, profile, row)
    case = load_case(_manifest(tmp_path, [item]))
    assert not case["events"]
    rejection, = case["rejections"]
    assert rejection["locator"] == "line:1" and rejection["reason"]


@pytest.mark.parametrize("identifiers", [{}, {"image_id": "", "evidence_id": "MEM-1"}, {"image_id": "a/b"}])
def test_missing_or_invalid_alias_is_rejected(identifiers):
    with pytest.raises(ValueError):
        adapt({"PID": 2, "TID": 4}, {"profile": "volatility_thread", **identifiers})
