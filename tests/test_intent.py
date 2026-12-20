"""The candidate rule uses only execution records and keeps all citations."""

from datetime import datetime, timedelta, timezone

import pytest

from revenant.intent import infer


def event(key, seconds=0, kind="shell_launch", **extra):
    stamp = datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=seconds)
    return {"event_id": key, "kind": kind, "host": "WS01", "object": "editor.exe",
            "source": "disk" if kind == "prefetch_run" else "windows",
            "utc": stamp.isoformat(timespec="microseconds").replace("+00:00", "Z"),
            "precision": "microsecond", **extra}


def test_copies_are_citations_and_support_omission_keeps_the_anchor():
    a = event("a", details={"record_id": 8, "pid": 13, "source_locator": "line:1"})
    b = event("b", details={"record_id": "8", "pid": 13, "source_locator": "line:44"})
    p = event("p", 5, "prefetch_run")
    rows = [a, a, b, p, {**p, "event_id": "q"}]
    [full] = infer(rows)
    assert infer(reversed(rows)) == [full]
    [shell] = infer([a, b])
    assert full["finding_id"] == shell["finding_id"]
    assert full["event_ids"] == ["a", "b", "p", "q"]
    assert full["assessment"] == "corroborated" and full["utc"] == a["utc"]
    assert shell["assessment"] == "single-source" and shell["event_ids"] == ["a", "b"]
    assert full["action"] == "application_launch" and full["rule_version"] == "intent-1"
    assert "user intent" in full["rationale"]


def test_distinct_shell_starts_in_one_second_remain_visible_and_unresolved():
    rows = [event("a", .23, details={"record_id": 2, "pid": 20}),
            event("b", .34, details={"record_id": 3, "pid": 30}),
            event("c", .66, details={"record_id": 4, "pid": 20}),
            event("p", 0, "prefetch_run", precision="second")]
    results = infer(rows)
    assert results == infer(reversed(rows))
    assert all(f["assessment"] == "unresolved" for f in results)
    assert {tuple(f["event_ids"]): f["conflicts"] for f in results} == {
        ("a",): ["b", "c"], ("b",): ["a", "c"], ("c",): ["a", "b"], ("p",): ["a", "b", "c"],
    }


def test_exact_second_boundaries_and_distinct_processes_competing_for_a_trace():
    a, b = event("a", -.01), event("b", .02)
    first, trace, second = infer([a, b, event("p", 0, "prefetch_run")])
    assert first["assessment"] == second["assessment"] == "single-source"
    assert trace["assessment"] == "unresolved" and trace["conflicts"] == ["a", "b"]


@pytest.mark.parametrize("kind", ["child_start", "other_start"])
def test_non_shell_start_can_explain_execution_but_does_not_establish_a_launch(kind):
    context = event("c", -5, kind)
    run = event("p", 0, "prefetch_run")
    assert not infer([context])
    [alone] = infer([context, run])
    assert alone["assessment"] == "unresolved" and alone["conflicts"] == ["c"]
    trace, candidate = infer([context, event("a", 1), run])
    assert candidate["assessment"] == "single-source" and candidate["event_ids"] == ["a"]
    assert trace["assessment"] == "unresolved" and trace["conflicts"] == ["a", "c"]


@pytest.mark.parametrize("kind", ["shell_launch", "prefetch_run"])
def test_imprecise_or_absent_times_never_join(kind):
    rows = [event("coarse", kind=kind, precision="minute"),
            event("undated", kind=kind, utc=None, precision="unknown"),
            event("p", kind="prefetch_run")]
    results = infer(rows)
    assert len(results) == 3 and results[-1]["utc"] is None
    assert all(r["assessment"] == "unresolved" and not r["conflicts"] for r in results)


def test_prefetch_alone_or_outside_scope_preserves_execution_only():
    rows = [event("late", 5.000001, "prefetch_run"), event("other", kind="prefetch_run", host="WS02"),
            event("different", kind="prefetch_run", object="other.exe")]
    traces = infer(rows)
    assert len(traces) == 3 and all(f["assessment"] == "unresolved" for f in traces)
    assert traces == [r for r in infer([event("shell"), *rows]) if r["assessment"] == "unresolved"]
    assert not infer([event("s", source="disk"), event("p", kind="prefetch_run", source="windows"),
                      event("snapshot", time_meaning="snapshot"), event("unknown", kind="process_snapshot"),
                      event("acquisition", time_meaning="acquisition"), event("empty", object="")])
