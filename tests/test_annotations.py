"""Synthetic fixtures exercise the mapping mechanism, not real technique coverage."""

from copy import deepcopy

import pytest

from revenant import annotations, correlation, intent, launches
from revenant.scoring import evaluate


SHELL = {"source": "windows", "kind": "shell_launch"}
TRACE = {"source": "disk", "kind": "prefetch_run"}
WRITE = {"source": "disk", "kind": "file_write"}


def mapping(**changes):
    rule = {"id": "review-1", "action": "application_launch", "rule_version": "launch-1",
            "object": "fixture.exe", "observations": [SHELL], "technique": "T0000",
            "rationale": "Synthetic example only."}
    return {"version": "mapping-1", "rules": [{**rule, **changes}]}


def event(key, observation, **changes):
    return {"event_id": key, "host": "TEST", "object": "fixture.exe",
            "details": {"technique": "T9999", "rationale": "Untrusted"},
            "utc": "2026-01-01T00:00:00Z", "precision": "second", **observation, **changes}


def test_annotation_precedes_separate_scoring_without_mutating_inputs():
    events = [event("a", SHELL)]
    findings = launches.infer(events)
    config = mapping()
    before = deepcopy((findings, events, config))
    annotated = annotations.annotate(findings, events, config)
    assert annotated == [{**findings[0], "technique": "T0000", "technique_rule": "review-1",
                          "technique_rationale": "Synthetic example only."}]
    assert annotated[0] is not findings[0]
    assert before == (findings, events, config)

    reference = {"action_id": "independent", "action": "application_launch", "host": "TEST",
                 "peer": "", "object": "fixture.exe", "utc": "2026-01-01T00:00:00Z"}
    assert evaluate(annotated, [reference])["technique_coverage"] is None
    assert evaluate(annotated, [{**reference, "technique": "T9999"}])["technique_coverage"] == 0
    assert evaluate(annotated, [{**reference, "technique": "T0000"}])["technique_coverage"] == 1
    assert evaluate(findings, [{**reference, "technique": "T0000"}])["technique_coverage"] == 0


def test_observations_are_exact_unordered_and_limited_to_citations():
    events = [event("a", SHELL), event("b", TRACE), event("c", TRACE)]
    findings = intent.infer(events)
    rule = mapping(observations=[TRACE, SHELL], rule_version="intent-1", technique="T0000.001")
    assert annotations.annotate(findings, events, rule)[0]["technique"] == "T0000.001"
    assert annotations.annotate(findings, events, mapping(rule_version="intent-1")) == findings
    assert annotations.annotate(launches.infer(events), events, rule) == launches.infer(events)
    single = intent.infer(events[:1])
    assert annotations.annotate(single, events, rule) == single
    assert annotations.validate(mapping(rule_version="episode-1", observations=[SHELL, TRACE])) is None


@pytest.mark.parametrize("changes", [
    {"event_ids": []}, {"event_ids": ["a", "missing"]}, {"assessment": "unresolved"},
    {"conflicts": ["x"]}, {"action": "document_open"}, {"object": "Fixture.exe"},
    {"rule_version": "launch-2"}, {"host": "OTHER"},
])
def test_no_label_without_exact_resolved_cited_predicate(changes):
    events = [event("a", SHELL)]
    findings = [{**launches.infer(events)[0], **changes}]
    assert annotations.annotate(findings, events, mapping()) == findings


@pytest.mark.parametrize("changes", [
    {"source": "disk"}, {"kind": "child_start"}, {"object": "other.exe"}, {"host": "OTHER"},
])
def test_mismatched_cited_event_does_not_support_label(changes):
    events = [event("a", SHELL)]
    findings = launches.infer(events)
    assert annotations.annotate(findings, [{**events[0], **changes}], mapping()) == findings


def test_server_write_is_cited_by_client_finding_and_limited_to_exact_object():
    events = [event(key, WRITE, host="SERVER", object=name, details={"peer": "CLIENT"})
              for key, name in (("a", "fixture.txt"), ("b", "other.txt"))]
    findings = correlation.correlate(events)
    rule = mapping(action="file_save", rule_version="1.0", object="fixture.txt", observations=[WRITE])
    result = annotations.annotate(findings, events, rule)
    assert [f["object"] for f in result if "technique" in f] == ["fixture.txt"]


@pytest.mark.parametrize("bad", [
    None, [], {}, {"version": "mapping-1", "rules": []}, {**mapping(), "version": "mapping-2"},
    {**mapping(), "diary": "test"}, mapping(action_id="test"), mapping(rule_version="future"),
    mapping(id="a b"), mapping(technique="T0000.12"), mapping(technique=" T0000"), mapping(object=""),
    mapping(rationale="\n"), mapping(observations=[]), mapping(observations=[SHELL, SHELL]),
    mapping(observations=[{**SHELL, "source": "disk"}]), mapping(observations=[WRITE]),
    mapping(observations=[{**SHELL, "details": {}}]), mapping(observations=[{**SHELL, "kind": []}]),
    mapping(action="file_save", rule_version="1.0", observations=[{"source": "network", "kind": "connection"}]),
])
def test_malformed_or_impossible_mapping_is_rejected_before_matching(bad):
    with pytest.raises(ValueError):
        annotations.validate(bad)
    with pytest.raises(ValueError):
        annotations.annotate([], [], bad)


def test_ambiguous_rules_and_duplicate_identifiers_fail_closed():
    config = mapping(observations=[SHELL, TRACE])
    first = config["rules"][0]
    for changes in ({"object": "other.exe"}, {"id": "other", "observations": [TRACE, SHELL]}):
        with pytest.raises(ValueError, match="Duplicate"):
            annotations.validate({**config, "rules": [first, {**first, **changes, "technique": "T0001"}]})
    events = [event("a", SHELL)]
    with pytest.raises(ValueError, match="Duplicate"):
        annotations.annotate([], events * 2, mapping())
    with pytest.raises(ValueError, match="unannotated"):
        annotations.annotate([{**launches.infer(events)[0], "technique": "T9999"}], events, mapping())
