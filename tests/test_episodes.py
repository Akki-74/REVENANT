"""Synthetic execution records only. No reference actions enter the rule."""

from datetime import datetime, timedelta, timezone

import pytest

from revenant import episodes, intent


def event(key, seconds=0, kind="shell_launch", parent="desktop.exe", **changes):
    stamp = datetime(2025, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=seconds)
    return {"event_id": key, "host": "WS01", "object": "viewer.exe", "kind": kind,
            "source": "disk" if kind == "prefetch_run" else "windows",
            "utc": stamp.isoformat(timespec="microseconds").replace("+00:00", "Z"),
            "precision": "microsecond", "details": {"parent": parent, "record_id": key}, **changes}


def test_window_is_inclusive_and_never_restarts_at_the_latest_member():
    rows = [event("a"), event("b", 1.2), event("c", 3), event("d", 4), event("e", 7.000001)]
    findings = episodes.infer(rows)
    assert findings == episodes.infer(reversed(rows))
    assert [f["event_ids"] for f in findings] == [["a", "b", "c"], ["d"], ["e"]]
    first = findings[0]
    assert first["utc"] == rows[0]["utc"] and first["precision"] == "microsecond"
    assert all(f["assessment"] == "single-source" and f["rule_version"] == "episode-1" for f in findings)
    assert "+1.200000 s" in first["rationale"] and "+3.000000 s" in first["rationale"]
    assert "user intent" in first["rationale"] and "Separate launches" in first["rationale"]
    assert len(intent.infer(rows)) == len(rows)
    assert first["finding_id"] != intent.infer(rows)[0]["finding_id"]


@pytest.mark.parametrize("parent", [None, "", " ", "?", "<unknown>", "UNKNOWN", "-", "other", "n/a", 0])
def test_missing_and_placeholder_parentage_does_not_collapse_distinct_candidates(parent):
    rows = [event("a", parent=parent), event("b", 1, parent=parent), event("c", 2, details={})]
    assert [f["event_ids"] for f in episodes.infer(rows)] == [["a"], ["b"], ["c"]]


def test_parent_host_program_and_recorded_parent_pid_partition_candidates():
    rows = [event("a"), event("b", 1, parent="launcher.exe"), event("c", 2, host="WS02"),
            event("d", 2, object="report.exe"), event("e", 3, parent="DESKTOP.EXE"),
            event("f", 5, details={"parent": "launcher.exe", "parent_pid": 3}),
            event("g", 6, details={"parent": "launcher.exe", "parent_pid": 4})]
    assert sorted(f["event_ids"] for f in episodes.infer(rows)) == [
        ["a", "e"], ["b"], ["c"], ["d"], ["f"], ["g"]]


def test_equal_second_starts_abstain_with_all_copies_even_inside_an_episode():
    rows = [event("a"), event("b", 1.3), event("c", 1.5), event("d", 2),
            event("trace", 1, "prefetch_run"), event("coarse", 2, precision="minute"),
            event("unknown", utc=None), event("child", 3, "child_start")]
    rows += [{**rows[1], "event_id": "copy"}, rows[0]]
    def abstentions(findings):
        return sorted((f["event_ids"], f["conflicts"], f["rationale"])
                      for f in findings if f["assessment"] == "unresolved")

    current = episodes.infer(rows)
    assert abstentions(current) == abstentions(intent.infer(rows))
    assert len(abstentions(current)) == 5
    assert [f["event_ids"] for f in current if f["assessment"] != "unresolved"] == [["a", "d"]]
    assert len({f["finding_id"] for f in current}) == len(current)


def test_unique_prefetch_support_keeps_every_citation_and_a_stable_anchor():
    first, last = event("a"), event("b", 3)
    shells = [first, last, {**last, "event_id": "copy"}]
    trace = event("p", 8, "prefetch_run")
    full, = episodes.infer([*shells, trace, {**trace, "event_id": "q"}])
    single, = episodes.infer(shells)
    assert full["finding_id"] == single["finding_id"] and full["utc"] == first["utc"]
    assert full["event_ids"] == ["a", "b", "copy", "p", "q"]
    assert full["assessment"] == "corroborated" and single["assessment"] == "single-source"
    assert "2 shell starts" in full["rationale"] and "within 5 seconds" in full["rationale"]
    assert episodes.WINDOW_SECONDS == 5
    outside = event("outside", 8.000001, "prefetch_run")
    assert episodes.infer([*shells, outside])[-1]["assessment"] == "unresolved"


def test_foreign_observations_cannot_support_or_seed_an_episode():
    assert not episodes.infer([event("a", source="disk"), event("b", time_meaning="snapshot"),
                               event("c", 1, "other_start"), event("d", 2, "child_start")])
