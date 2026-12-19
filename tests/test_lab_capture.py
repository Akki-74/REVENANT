"""Controlled workload contracts and publication on complete receipt only."""

from collections import Counter
import csv
from datetime import datetime
from hashlib import sha256
import json

import pytest

from revenant import lab_capture


def test_reproducible_schedule_with_preserved_mean():
    schedule = lab_capture._schedule(314159, 80)
    assert schedule == lab_capture._schedule(314159, 80)
    assert schedule != lab_capture._schedule(42, 80)
    writes, gaps = zip(*schedule)
    assert Counter(writes) == {True: 16, False: 4}
    assert gaps[0] == 0 and all(40 <= gap <= 120 for gap in gaps[1:])
    assert sum(gaps) / 19 == pytest.approx(80)


def test_private_loopback_session_has_distinct_contacts_and_verified_files(tmp_path):
    target = tmp_path / "session"
    lab_capture.collect(target, "review-1", 16, size=129, gap_ms=0, ack_ms=0)
    assert list(tmp_path.iterdir()) == [target]
    assert {p.name for p in target.rglob("*") if p.is_file()} == {
        "network.jsonl", "disk.jsonl", "manifest.json", "actions.csv",
    }
    with (target / "actions.csv").open(encoding="utf-8", newline="") as file:
        labels = list(csv.DictReader(file))
    assert len({row["action_id"] for row in labels}) == 36
    assert Counter(row["action"] for row in labels) == {"connection": 20, "file_save": 16}
    assert all((row["host"], row["peer"]) == ("CLIENT", "SERVER") and
               datetime.fromisoformat(row["utc"]).tzinfo for row in labels)
    evidence = target / "evidence"
    manifest = json.loads((evidence / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["case_id"] == "LAB-REVIEW-1" and manifest["kind"] == "lab"
    assert len(manifest["evidence"]) == 2 and manifest["limitations"]
    originals = {}
    for item in manifest["evidence"]:
        raw = (evidence / item["path"]).read_bytes()
        assert item["size_bytes"] == len(raw) and item["sha256"] == sha256(raw).hexdigest()
        assert b"action_id" not in raw and b"actions.csv" not in raw
        originals[item["source"]] = [json.loads(line) for line in raw.splitlines()]
        assert item["host"] == ("CLIENT" if item["source"] == "network" else "SERVER")
    network, disk = originals["network"], originals["disk"]
    contacts = {row["object"] for row in network}
    saves = {row["object"] for row in disk}
    assert len(network) == len(contacts) == 20 and len(disk) == len(saves) == 16
    assert len(contacts - saves) == 4
    assert contacts == {row["object"] for row in labels if row["action"] == "connection"}
    assert saves == {row["object"] for row in labels if row["action"] == "file_save"}
    for row in network:
        assert row["kind"] == "connection" and row["time_meaning"] == "tcp_accept"
        assert row["details"]["peer"] == "SERVER" and "size_bytes" not in row["details"]
    for row in disk:
        assert row["kind"] == "file_write" and row["time_meaning"] == "filesystem_last_write"
        details = row["details"]
        assert details["peer"] == "CLIENT" and details["size_bytes"] == 129
        token = bytes.fromhex(row["object"].removesuffix(".bin"))
        assert details["sha256"] == sha256((token * 9)[:129]).hexdigest()
        assert int(details["mtime_ns"]) > 0


def test_unexpected_disk_bytes_abort_and_remove_all_temporary_files(tmp_path, monkeypatch):
    def interrupted(folder, *args):
        (folder / ("0" * 32 + ".bin")).write_bytes(b"corrupt")
        return [], []

    monkeypatch.setattr(lab_capture, "_workload", interrupted)
    with pytest.raises(ValueError, match="content mismatch"):
        lab_capture.collect(tmp_path / "run", "failure", 1, size=7, gap_ms=0, ack_ms=0)
    assert list(tmp_path.iterdir()) == []


def test_refuse_existing_output_before_opening_listener(tmp_path):
    with pytest.raises(ValueError, match="fresh"):
        lab_capture.collect(tmp_path, "repeat", 2, size=16, gap_ms=0, ack_ms=0)


@pytest.mark.parametrize("bad", [
    {"slug": "../other"}, {"size": 0}, {"size": 2**31}, {"gap_ms": -1},
    {"ack_ms": True}, {"ack_ms": 10_001}, {"seed": "seed"},
])
def test_invalid_parameters_never_start_capture(tmp_path, bad):
    options = {"slug": "test", "seed": 1, "size": 32, "gap_ms": 0, "ack_ms": 0}
    with pytest.raises(ValueError, match="parameters"):
        lab_capture.collect(tmp_path / "run", **{**options, **bad})
    assert list(tmp_path.iterdir()) == []
