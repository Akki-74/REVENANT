"""Apply a predeclared analyst mapping to evidence-linked, resolved findings.

The analyst reviews the meaning of each mapping. This module checks its shape
and predicates only. It does not consult a diary or infer intent from metadata.
"""

import re


VERSION = "mapping-1"
_FIELDS = {"id", "action", "rule_version", "object", "observations", "technique", "rationale"}
_ANNOTATION = {"technique", "technique_rule", "technique_rationale"}

# Explicitly admit only evidence combinations produced by the reviewed rules.
# A new reconstruction version needs review before inheriting any mappings.
_SOURCES = {
    "document_open": "windows", "process_start": "windows", "process_close": "windows",
    "process_snapshot": "memory", "connection": "network", "file_write": "disk",
    "save_request": "windows", "shell_launch": "windows", "prefetch_run": "disk",
}
_LAUNCH = ({"shell_launch"}, {"shell_launch", "prefetch_run"})
_KINDS = {
    ("1.0", "document_open"): ({"document_open"},),
    ("1.0", "process_start"): ({"process_start"}, {"process_start", "process_snapshot", "process_close"}),
    ("1.0", "process_close"): ({"process_close"},),
    ("1.0", "connection"): ({"connection"},),
    ("1.0", "file_save"): ({"file_write"}, {"file_write", "connection"},
                           {"file_write", "save_request"}, {"file_write", "save_request", "connection"}),
    ("launch-1", "application_launch"): (*_LAUNCH, {"prefetch_run"}),
    ("intent-1", "application_launch"): _LAUNCH,
    ("episode-1", "application_launch"): _LAUNCH,
}


def _text(value):
    return isinstance(value, str) and value.isprintable() and value.strip() == value and bool(value)


def _predicate(record, observations):
    return record["rule_version"], record["action"], record["object"], observations


def _index(mapping):
    if (not isinstance(mapping, dict) or set(mapping) != {"version", "rules"}
            or mapping["version"] != VERSION or not isinstance(mapping["rules"], list)
            or not mapping["rules"]):
        raise ValueError("Expected a mapping-1 document with a nonempty rules list")
    ids, rules = set(), {}
    for rule in mapping["rules"]:
        if (not isinstance(rule, dict) or set(rule) != _FIELDS
                or not all(_text(rule[k]) for k in _FIELDS - {"observations"})
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", rule["id"])
                or not re.fullmatch(r"T[0-9]{4}(?:\.[0-9]{3})?", rule["technique"])
                or not isinstance(rule["observations"], list)):
            raise ValueError("Invalid technique mapping rule")
        observations = set()
        for item in rule["observations"]:
            if (not isinstance(item, dict) or set(item) != {"source", "kind"}
                    or not _text(item["kind"]) or not _text(item["source"])
                    or _SOURCES.get(item["kind"]) != item["source"]):
                raise ValueError("Invalid mapping observation")
            observations.add((item["source"], item["kind"]))
        kinds = {kind for _, kind in observations}
        if (len(observations) != len(rule["observations"])
                or kinds not in _KINDS.get((rule["rule_version"], rule["action"]), ())):
            raise ValueError("Unsupported mapping observations for this action and rule version")
        key = _predicate(rule, frozenset(observations))
        if rule["id"] in ids or key in rules:
            raise ValueError("Duplicate mapping ID or predicate")
        ids.add(rule["id"])
        rules[key] = rule
    return rules


def validate(mapping: dict) -> None:
    """Reject unknown fields, ambiguous predicates and unsupported rule versions."""
    _index(mapping)


def annotate(findings, events, mapping: dict) -> list[dict]:
    """Match the exact set of cited observation types, ignoring duplicate exports."""
    rules = _index(mapping)
    evidence = {}
    for event in events:
        key = event["event_id"]
        if key in evidence:
            raise ValueError("Duplicate event ID in mapping evidence")
        evidence[key] = event

    result = []
    for finding in findings:
        if _ANNOTATION.intersection(finding):
            raise ValueError("Expected unannotated reconstruction findings")
        item = finding.copy()
        result.append(item)
        if (item["assessment"] not in {"single-source", "corroborated"}
                or item.get("conflicts") or not item.get("event_ids")):
            continue
        cited = [evidence.get(key) for key in item["event_ids"]]
        if any(e is None or e["object"] != item["object"]
               or e["host"] != (item["peer"] if e["kind"] == "file_write" else item["host"])
               for e in cited):
            continue
        observations = frozenset((e["source"], e["kind"]) for e in cited)
        rule = rules.get(_predicate(item, observations))
        if rule:
            item.update(technique=rule["technique"], technique_rule=rule["id"],
                        technique_rationale=rule["rationale"])
    return result


def check(findings, events, mapping):
    """Verify the entire attribution set, including omissions, against frozen citations."""
    if mapping is None:
        if any(_ANNOTATION.intersection(finding) for finding in findings):
            raise ValueError("Analyst attributions require a frozen mapping")
        return
    stripped = [{k: v for k, v in finding.items() if k not in _ANNOTATION} for finding in findings]
    if annotate(stripped, events, mapping) != findings:
        raise ValueError("Analyst attributions disagree with the mapping and cited records")
