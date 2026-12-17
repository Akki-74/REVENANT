"""Acceptance cases for the offline reconstruction rules."""

from copy import deepcopy

import pytest

from revenant.correlation import RULE_VERSION, correlate


def observation(event_id, kind, second, *, precision="second", host=None, peer=None,
                pid=21, name=None):
    source = {"connection": "network", "file_write": "disk",
              "process_snapshot": "memory"}.get(kind, "windows")
    details = {}
    if kind in {"file_write", "save_request", "connection"}:
        details["peer"] = peer or ("WS01" if kind == "file_write" else "FS01")
    if kind.startswith("process_"):
        details["pid"] = pid
    return {
        "event_id": event_id,
        "source": source,
        "host": host or ("FS01" if kind == "file_write" else "WS01"),
        "object": name or ("editor.exe" if kind.startswith("process_") else "file.txt"),
        "kind": kind,
        "details": details,
        "precision": precision,
        "utc": f"2026-05-01T11:35:{second:02d}.000000Z" if second is not None else None,
    }


def findings(events, action="file_save"):
    return [f for f in correlate(events) if f["action"] == action]


def test_a1_duplicate_write_is_cited_once_per_record_but_only_one_action():
    events = [
        observation("request", "save_request", 10),
        observation("flow", "connection", 11),
        observation("write", "file_write", 12),
        observation("duplicate", "file_write", 12),
        observation("noise", "background", 10),
    ]
    before = deepcopy(events)
    [save] = findings(events)
    assert save["assessment"] == "corroborated"
    assert save["event_ids"] == ["duplicate", "flow", "request", "write"]
    assert (save["host"], save["peer"]) == ("WS01", "FS01")
    assert save["utc"] == events[2]["utc"]
    assert save["rule_version"] == RULE_VERSION
    assert not save["conflicts"]
    assert correlate(events[::-1]) == correlate(events)
    assert events == before


def test_a3_host_time_name_and_pid_constrain_snapshot_join():
    events = [
        observation("start", "process_start", 5),
        observation("other-host", "process_snapshot", 6, host="FS01"),
        observation("other-pid", "process_snapshot", 6, pid=23),
        observation("coarse", "process_snapshot", 6, precision="minute"),
        observation("untimed", "process_snapshot", None),
        observation("later", "process_snapshot", 12),
        observation("exit", "process_close", 10),
    ]
    [start] = findings(events, "process_start")
    assert start["event_ids"] == ["start"]
    assert start["assessment"] == "single-source"
    events.append(observation("match", "process_snapshot", 8))
    [start] = findings(events, "process_start")
    assert start["event_ids"] == ["exit", "match", "start"]
    assert start["utc"] == events[0]["utc"]


def test_pid_reuse_ends_the_previous_lifetime():
    events = [
        observation("first", "process_start", 1),
        observation("second", "process_start", 3),
        observation("snapshot", "process_snapshot", 4),
        observation("exit", "process_close", 5),
    ]
    first, second = findings(events, "process_start")
    assert first["event_ids"] == ["first"]
    assert second["event_ids"] == ["exit", "second", "snapshot"]


def test_snapshot_identifying_a_different_process_is_a_conflict():
    [start] = findings([
        observation("start", "process_start", 1),
        observation("snapshot", "process_snapshot", 2, name="monitor.exe"),
        observation("exit", "process_close", 3),
    ], "process_start")
    assert start["assessment"] == "unresolved"
    assert start["conflicts"] == ["snapshot"]
    assert start["event_ids"] == ["exit", "start"]


def test_simultaneous_start_and_exit_cannot_distinguish_lifetimes():
    events = [
        observation("first", "process_start", 1),
        observation("a", "process_close", 2),
        observation("b", "process_start", 2),
        observation("snapshot", "process_snapshot", 3),
        observation("exit", "process_close", 4),
    ]
    assert all(f["assessment"] == "single-source" for f in findings(events, "process_start"))


@pytest.mark.parametrize("with_request", [True, False])
def test_a4_connection_without_completed_write(with_request):
    events = [observation("flow", "connection", 11)]
    if with_request:
        events.append(observation("request", "save_request", 10))
    [save] = findings(events)
    assert save["assessment"] == "unresolved"
    assert "flow" in save["event_ids"]
    [link] = findings(events, "connection")
    assert link["assessment"] == "single-source"


@pytest.mark.parametrize("candidate", [
    observation("r", "save_request", 1),
    observation("r", "save_request", 11),
    observation("r", "save_request", 9, name="other.txt"),
    observation("r", "save_request", 9, peer="FS02"),
    observation("r", "save_request", 9, host="WS02"),
    observation("r", "save_request", 9, precision="minute"),
    observation("r", "save_request", None, precision="unknown"),
])
def test_do_not_attach_unrelated_or_imprecise_requests(candidate):
    saves = findings([candidate, observation("w", "file_write", 10)])
    assert len(saves) == 2
    assert all(len(save["event_ids"]) == 1 for save in saves)
    assert {save["assessment"] for save in saves} == {"single-source", "unresolved"}


def test_duplicate_exports_do_not_corroborate_each_other():
    [save] = findings([observation("a", "file_write", 8), observation("b", "file_write", 8)])
    assert save["event_ids"] == ["a", "b"]
    assert save["assessment"] == "single-source"


def test_connection_after_completion_cannot_support_a_previous_save():
    first, later = findings([
        observation("w", "file_write", 8),
        observation("link", "connection", 9),
    ])
    assert first["event_ids"] == ["w"]
    assert later["assessment"] == "unresolved"


def test_precise_time_windows_support_dates_at_calendar_boundaries():
    [save] = findings([
        {**observation("r", "save_request", 0), "utc": "0001-01-01T00:00:00.000000Z"},
        {**observation("w", "file_write", 1, precision="nanosecond"),
         "utc": "0001-01-01T00:00:01.000000Z"},
    ])
    assert save["assessment"] == "corroborated"


def test_ambiguous_requests_are_conflicts():
    [save] = findings([
        observation("a", "save_request", 8),
        observation("b", "save_request", 9),
        observation("w", "file_write", 10),
    ])
    assert save["assessment"] == "unresolved"
    assert save["event_ids"] == ["w"]
    assert save["conflicts"] == ["a", "b"]


def test_single_request_cannot_corroborate_two_writes():
    saves = findings([
        observation("r", "save_request", 5),
        observation("w", "file_write", 8),
        observation("x", "file_write", 10),
    ])
    assert len(saves) == 2
    assert all(save["assessment"] == "unresolved" for save in saves)
    assert saves[0]["conflicts"] == ["r", "x"]
    assert saves[1]["conflicts"] == ["r", "w"]


def test_inventory_presence_and_snapshot_times_do_not_infer_execution():
    assert correlate([
        observation("inventory", "inventory", 5),
        observation("image", "process_snapshot", 6),
        {**observation("s", "process_start", 6), "time_meaning": "snapshot"},
    ]) == []


def test_undated_and_minute_precision_retained():
    [coarse, unknown] = findings([
        observation("unknown", "document_open", None, precision="unknown"),
        observation("coarse", "document_open", 0, precision="minute"),
    ], "document_open")
    assert coarse["precision"] == "minute"
    assert unknown["utc"] is None
    assert coarse["finding_id"] != unknown["finding_id"]
