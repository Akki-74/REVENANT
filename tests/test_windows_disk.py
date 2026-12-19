"""Projection checks with generated records and optional pinned offline samples."""

from collections import Counter
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import tarfile
from types import SimpleNamespace

import pytest

from revenant.datasets import disk, windows


SAMPLES = Path(__file__).resolve().parents[1] / "cases" / "source-cache"
BASELINE = SAMPLES / windows.SOURCES["baseline"]["sha256"]
MFT = SAMPLES / disk.SOURCES["mft"]["sha256"]


def _event(eid, computer="original-host"):
    provider = "Microsoft-Windows-Sysmon" if eid in (1, 5) else "Microsoft-Windows-Security-Auditing"
    system = {
        "EventID": eid, "EventRecordID": "22", "Computer": computer,
        "Provider": {"#attributes": {"Name": provider}},
        "TimeCreated": {"#attributes": {"SystemTime": "2022-04-04T14:01:03.002000Z"}},
    }
    image = r"C:\sample\private-folder\Example.exe"
    fields = {
        "Image": image, "ProcessId": "42" if eid in (1, 5) else "0x2A",
        "UtcTime": "2022-04-04 14:01:02.999", "ProcessName": image,
        "NewProcessId": "0x2A", "NewProcessName": image,
        "ExtraField": "omit-this-value",
    }
    return {"System": system, "EventData": fields}


@pytest.mark.parametrize("eid,channel,kind", [
    (1, windows.SYSMON, "process_start"),
    (5, windows.SYSMON, "process_close"),
    (4688, windows.SECURITY, "process_start"),
    (4689, windows.SECURITY, "process_close"),
])
def test_projection_replaces_host_and_keeps_only_process_metadata(eid, channel, kind):
    [row] = windows._rows([_event(99), _event(eid)], channel)
    assert (row["host"], row["source"], row["kind"]) == ("SERVER-01", "windows", kind)
    assert row["object"] == "Example.exe"
    logged = "2022-04-04T14:01:03.002000Z"
    sysmon = channel == windows.SYSMON
    assert row["time_meaning"] == ("action" if sysmon else "logged")
    assert row["timestamp"] == ("2022-04-04T14:01:02.999Z" if sysmon else logged)
    assert row["details"] == {
        "input_key": "baseline", "channel": "Sysmon" if sysmon else "Security",
        "event_id": eid, "record_id": 22, "logged_utc": logged, "pid": 42,
        "source_locator": f"{channel}.evtx#record=22",
    }
    assert all(token not in str(row) for token in ("private-folder", "original-host", "omit-this-value"))


def test_projection_requires_one_machine_and_the_expected_provider():
    with pytest.raises(ValueError, match="machine"):
        list(windows._rows([_event(1), _event(5, "another-host")], windows.SYSMON))
    wrong = _event(1)
    wrong["System"]["Provider"]["#attributes"]["Name"] = "different-provider"
    with pytest.raises(ValueError, match="provider"):
        list(windows._rows([wrong], windows.SYSMON))


def test_record_window_is_half_open_and_does_not_read_another_channel(monkeypatch):
    archive = BytesIO()
    with tarfile.open(fileobj=archive, mode="w:gz") as bundle:
        for channel in (windows.SECURITY, windows.SYSMON):
            content = channel.encode()
            member = tarfile.TarInfo(f"win2022-evtx/{channel}.evtx")
            member.size = len(content)
            bundle.addfile(member, BytesIO(content))

    def parse(stream):
        assert stream.read() == windows.SYSMON.encode()
        times = ["13:59:59.999Z", "14:00:00Z", "14:04:59.999Z", "14:05:00Z"]
        return SimpleNamespace(records_json=lambda: [
            {"timestamp": "2022-04-04T" + t, "data": json.dumps({"Event": i})}
            for i, t in enumerate(times)
        ])

    monkeypatch.setattr(windows, "PyEvtxParser", parse)
    assert list(windows._channel(archive.getvalue(), windows.SYSMON)) == [1, 2]


def _paired_rows():
    [event] = windows._rows([_event(1)], windows.SYSMON)
    [reference] = windows._rows([_event(4688)], windows.SECURITY)
    primary = dict(event, event_id="ev-a", utc=event["timestamp"])
    reference["object"] = reference["object"].upper()
    return primary, reference


def test_channel_comparison_respects_second_boundaries_and_signed_delta():
    primary, reference = _paired_rows()
    result = windows.compare([primary], [reference])
    assert result["summary"]["same_second"] == 0
    assert result["pairs"] == [{
        "event_id": "ev-a", "reference_locator": reference["details"]["source_locator"],
        "delta_microseconds": -3000, "same_second": False,
    }]
    primary["utc"] = "2022-04-04T14:01:05.002000Z"
    assert windows.compare([primary], [reference])["summary"]["matched"] == 1
    primary["utc"] = "2022-04-04T14:01:05.002001Z"
    assert not windows.compare([primary], [reference])["pairs"]


@pytest.mark.parametrize("field,other", [
    ("host", "another"), ("kind", "process_close"), ("object", "other.exe"), ("pid", 71),
])
def test_channel_comparison_requires_all_identity_fields(field, other):
    primary, reference = _paired_rows()
    target = primary["details"] if field == "pid" else primary
    target[field] = other
    assert not windows.compare([primary], [reference])["pairs"]


def test_ambiguous_channel_pairs_are_excluded_in_both_directions():
    primary, reference = _paired_rows()
    other = dict(reference, details={**reference["details"], "source_locator": "ref-b"})
    for events, refs in (([primary, dict(primary, event_id="ev-b")], [reference]),
                         ([primary], [reference, other])):
        result = windows.compare(events, refs)
        assert not result["pairs"]
        assert result["unpaired_primary"] == [e["event_id"] for e in events]
        assert result["unpaired_reference"] == [r["details"]["source_locator"] for r in refs]


def test_disk_projection_limits_records_and_keeps_both_timestamp_families(monkeypatch):
    def record(segment, name, allocated=True):
        attr = {field: 123_456_700 for field in disk.FIELDS.values()}
        info = SimpleNamespace(**attr)
        filename = SimpleNamespace(**attr, file_name=name)
        filename.creation_time_ns += 100
        return SimpleNamespace(
            segment=segment, header=SimpleNamespace(Flags=int(allocated), SequenceNumber=4),
            attributes=SimpleNamespace(STANDARD_INFORMATION=[info], FILE_NAME=[filename]),
        )

    def segments(first, last):
        assert (first, last) == (178, 254)
        yield record(178, "Example.DLL")
        yield record(179, "deleted.sys", allocated=False)
        yield record(180, "private.txt")
        yield record(181, r"C:\private\filename.dll")
        yield record(182, "driver.sys")
        missing = record(183, "unpaired.dll")
        missing.attributes.FILE_NAME = []
        yield missing

    monkeypatch.setattr(disk, "NTFS", lambda mft: SimpleNamespace(mft=SimpleNamespace(segments=segments)))
    rows = disk.project({"mft": b""})
    assert len(rows) == 16
    assert {r["object"] for r in rows} == {"Example.DLL", "driver.sys"}
    assert {r["host"] for r in rows} == {"VOLUME-01"}
    assert {r["kind"] for r in rows} == {"file_metadata"}
    by_locator = {r["details"]["source_locator"]: r for r in rows}
    assert len(by_locator) == len(rows)
    first = by_locator["record:178/$STANDARD_INFORMATION[0]/created"]
    second = by_locator["record:178/$FILE_NAME[0]/created"]
    assert first["timestamp"] == "1970-01-01T00:00:00.1234567Z"
    assert second["timestamp"] == "1970-01-01T00:00:00.1234568Z"
    assert second["details"]["unix_ns"] == "123456800"
    assert first["time_meaning"] != second["time_meaning"]


@pytest.mark.skipif(not MFT.is_file(), reason="Optional offline MFT sample unavailable")
def test_pinned_disk_sample():
    data = MFT.read_bytes()
    assert sha256(data).hexdigest() == disk.SOURCES["mft"]["sha256"]
    rows = disk.project({"mft": data})
    assert len(rows) == len({r["details"]["source_locator"] for r in rows}) == 288
    counts = Counter(r["details"]["record"] for r in rows)
    assert len(counts) == 36 and set(counts.values()) == {8}


@pytest.mark.skipif(not BASELINE.is_file(), reason="Optional offline Windows baseline unavailable")
def test_pinned_channel_agreement():
    data = BASELINE.read_bytes()
    assert sha256(data).hexdigest() == windows.SOURCES["baseline"]["sha256"]
    inputs = {"baseline": data}
    rows = windows.project(inputs)
    assert Counter(r["kind"] for r in rows) == {"process_start": 255, "process_close": 256}
    assert len({r["details"]["source_locator"] for r in rows}) == 511
    primary = [dict(r, utc=r["timestamp"], event_id=str(i)) for i, r in enumerate(rows)]
    summary = windows.cross_check(inputs, primary)["summary"]
    assert (summary["total"], summary["matched"], summary["same_second"]) == (511, 511, 498)
