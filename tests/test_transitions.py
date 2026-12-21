import pytest

from revenant import transitions


SECURITY = "Microsoft-Windows-Security-Auditing"
START = "Microsoft-Windows-Kernel-General"
STAMP = "2026-01-01T12:00:00.000000Z"


def event(key, code=4800, provider=SECURITY, channel="Security", record=1, **changes):
    return {
        "event_id": key, "host": "WS01", "source": "windows", "kind": "windows_transition",
        "object": "workstation", "utc": STAMP, "precision": "second", "time_meaning": "action",
        "details": {"channel": channel, "provider": provider, "event_id": code, "record_id": record},
        **changes,
    }


@pytest.mark.parametrize("code,provider,channel,action,precision", [
    (4800, SECURITY, "Security", "workstation_lock", "second"),
    (4801, SECURITY, "Security", "workstation_unlock", "millisecond"),
    (1074, "User32", "System", "power_request", "microsecond"),
    (12, START, "System", "os_start", "nanosecond"),
])
def test_transition_keeps_record_time_and_limits_attribution(code, provider, channel, action, precision):
    row = event("a", code, provider, channel, precision=precision)
    finding, = transitions.infer([row])
    assert transitions.ACTIONS[channel, provider, code] == finding["action"] == action
    assert finding["rule_version"] == transitions.RULE_VERSION == "transition-1"
    assert finding["assessment"] == "single-source"
    assert finding["utc"] == STAMP and finding["precision"] == precision
    assert finding["host"] == "WS01" and finding["peer"] == ""
    assert finding["object"] == "workstation" and finding["event_ids"] == ["a"]
    assert not finding["conflicts"] and "user intent" in finding["rationale"]
    if channel == "System":
        assert "power" in finding["rationale"]


def test_other_providers_channels_and_context_events_cannot_support_or_conflict():
    start = event("start", 12, START, "System")
    ignored = [
        event("other", 12, "Microsoft-Windows-Wininit", "System"),
        event("boot", 6005, "EventLog", "System"),
        event("kernel", 109, "Microsoft-Windows-Kernel-Power", "System"),
        event("wrong-channel", 4800, SECURITY, "System"),
        event("wrong-provider", 1074, START, "System"),
    ]
    assert transitions.infer(ignored) == []
    assert transitions.infer([*ignored, start]) == transitions.infer([start])


@pytest.mark.parametrize("changes", [
    {"source": "disk"}, {"kind": "windows_event"}, {"object": "other"},
    {"time_meaning": "snapshot"}, {"time_meaning": "collection"}, {"time_meaning": "acquisition"},
    {"details": None}, {"details": {}}, {"provider": []}, {"channel": {}},
    {"code": "4800"}, {"code": 4800.0}, {"record": True}, {"record": 1.0},
    {"record": "1"}, {"record": 0}, {"record": -1}, {"record": None},
])
def test_only_canonical_observations_with_numeric_record_identity_qualify(changes):
    assert transitions.infer([event("a", **changes)]) == []


def test_coarse_and_undated_observations_remain_unresolved_and_sort_last_if_undated():
    rows = [event("missing", utc=None, precision="unknown"),
            event("coarse", record=2, precision="minute")]
    coarse, missing = transitions.infer(rows)
    assert coarse["precision"] == "minute" and coarse["utc"] == STAMP
    assert missing["utc"] is None and missing["precision"] == "unknown"
    assert all(f["assessment"] == "unresolved" and "UTC second" in f["rationale"]
               for f in [coarse, missing])


def test_duplicate_exports_share_citations_only_within_one_host_channel_and_record():
    rows = [event("b"), event("a"), event("a"), event("c", record=2), event("d", host="WS02"),
            event("e", 1074, "User32", "System")]
    findings = transitions.infer(rows)
    assert findings == transitions.infer(reversed(rows))
    assert sorted(f["event_ids"] for f in findings) == [["a", "b"], ["c"], ["d"], ["e"]]
    assert len({f["finding_id"] for f in findings}) == 4
    assert all(f["assessment"] == "single-source" and not f["conflicts"] for f in findings)


@pytest.mark.parametrize("different", [
    {"code": 4801}, {"utc": "2026-01-01T12:00:01.000000Z"}, {"precision": "minute"},
    {"utc": None, "precision": "unknown"},
])
def test_disagreeing_copies_never_resolve_by_order_or_majority(different):
    rows = [event("b"), event("a"), event("c", **different)]
    findings = transitions.infer(rows)
    assert findings == transitions.infer(reversed(rows))
    assert sorted((f["event_ids"], f["conflicts"]) for f in findings) == [
        (["a", "b"], ["c"]), (["c"], ["a", "b"])]
    assert all(f["assessment"] == "unresolved" and "disagree" in f["rationale"] for f in findings)
