"""Evidence-only launch correlation and source omission behavior."""

from datetime import datetime, timedelta, timezone

import pytest

from revenant.launches import infer


def event(key, seconds, kind="prefetch_run", **extra):
    when = datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=seconds)
    return {"event_id": key, "kind": kind, "host": "HOST", "object": "editor.exe",
            "source": "disk" if kind == "prefetch_run" else "windows",
            "utc": when.isoformat(timespec="microseconds").replace("+00:00", "Z"),
            "precision": "microsecond", **extra}


def test_each_run_supports_only_the_nearest_shell_and_anchors_keep_their_ids():
    shells = [event("a", 0, "shell_launch"), event("b", 6, "shell_launch")]
    runs = [event("start", -5), event("left", 2), event("right", 4), event("end", 11)]
    rows = [*shells, *runs, runs[0], event("context", 2, "child_start")]
    results = infer(rows)
    assert results == infer(reversed(rows))
    assert [r["event_ids"] for r in results] == [["a", "left", "start"], ["b", "end", "right"]]
    assert all(r["assessment"] == "corroborated" and not r["conflicts"] for r in results)
    alone = infer(shells)
    assert [r["finding_id"] for r in results] == [r["finding_id"] for r in alone]
    assert all(r["assessment"] == "single-source" for r in alone)
    assert all(r["rule_version"] == "launch-1" and r["action"] == "application_launch"
               and r["peer"] == "" for r in results)
    assert [r["utc"] for r in results] == [s["utc"] for s in shells]


def test_equidistant_run_cannot_choose_a_shell():
    results = infer([event("a", 0, "shell_launch"), event("b", 4, "shell_launch"), event("p", 2)])
    assert [r["assessment"] for r in results] == ["single-source", "unresolved", "single-source"]
    assert results[1]["event_ids"] == ["p"]
    assert results[1]["conflicts"] == ["a", "b"]


@pytest.mark.parametrize("kind", ["child_start", "other_start"])
def test_background_activity_can_explain_prefetch_but_never_starts_a_claim(kind):
    context = event("context", 10, kind)
    assert not infer([context])
    [claim] = infer([context, event("p", 15)])
    assert claim["event_ids"] == ["p"] and claim["conflicts"] == ["context"]
    assert claim["assessment"] == "unresolved"
    assert "background" in claim["rationale"]


def test_prefetch_groups_use_a_fixed_window_and_preserve_source_precision():
    rows = [event("first", 0, precision="second"), event("second", 5),
            event("third", 5.000001), event("fourth", 9)]
    results = infer(reversed(rows))
    assert [r["event_ids"] for r in results] == [["first", "second"], ["fourth", "third"]]
    assert results[0]["precision"] == "second"
    assert results[1]["utc"] == rows[2]["utc"]
    assert all(r["assessment"] == "single-source" and "intent" in r["rationale"] for r in results)


def test_no_matches_across_hosts_programs_or_imprecise_timestamps():
    rows = [event("shell", 0, "shell_launch"), event("late", 5.000001),
            event("elsewhere", 0, host="OTHER"), event("different", 0, object="other.exe"),
            event("unknown", 0, utc=None, precision="unknown"), event("coarse", 0, precision="minute")]
    results = infer(rows)
    assert len(results) == len(rows)
    assert all(r["assessment"] == "single-source" and len(r["event_ids"]) == 1 for r in results)
    assert results[-1]["utc"] is None


def test_rejects_unrelated_records_and_incorrect_sources():
    assert not infer([event("a", 0, "shell_launch", source="disk"), event("b", 0, source="windows"),
                      event("c", 0, "process_start"), event("d", 0, object=""),
                      event("e", 0, time_meaning="collection")])
