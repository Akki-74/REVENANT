"""Attribute Windows workstation state changes to their original event records."""

from collections import defaultdict
from hashlib import sha256
import json


RULE_VERSION = "transition-1"
ACTIONS = {
    ("Security", "Microsoft-Windows-Security-Auditing", 4800): "workstation_lock",
    ("Security", "Microsoft-Windows-Security-Auditing", 4801): "workstation_unlock",
    ("System", "User32", 1074): "power_request",
    ("System", "Microsoft-Windows-Kernel-General", 12): "os_start",
}
_REASONS = {
    "workstation_lock": "Windows recorded a workstation lock. This cannot establish user intent.",
    "workstation_unlock": "Windows recorded a workstation unlock. This cannot establish user intent.",
    "power_request": "Windows recorded a shutdown or restart request. The request cannot establish "
                     "user intent, completion or the time of a power change.",
    "os_start": "Windows recorded operating system startup. This cannot establish user intent "
                "or the time the machine received power.",
}
_PRECISE = {"second", "millisecond", "microsecond", "nanosecond"}


def infer(events):
    """Keep separate records distinct, even when they share an action and timestamp."""
    records = defaultdict(lambda: defaultdict(set))
    for event in events:
        if (event.get("source") != "windows" or event.get("kind") != "windows_transition"
                or event.get("object") != "workstation" or event.get("time_meaning", "action") != "action"):
            continue
        details = event.get("details")
        if not isinstance(details, dict):
            continue
        channel, provider = details.get("channel"), details.get("provider")
        code, record = details.get("event_id"), details.get("record_id")
        if (not isinstance(channel, str) or not isinstance(provider, str)
                or type(code) is not int or type(record) is not int or record <= 0):
            continue
        action = ACTIONS.get((channel, provider, code))
        if action:
            variants = records[event["host"], channel, record]
            variants[action, event["utc"], event["precision"]].add(event["event_id"])

    findings = []
    for (host, _, _), variants in records.items():
        # A disagreement leaves every version unresolved. Never select one by input order.
        citations = set().union(*variants.values())
        for (action, utc, precision), copies in variants.items():
            ids = sorted(copies)
            identity = json.dumps([RULE_VERSION, action, ids], separators=(",", ":"))
            reason = _REASONS[action]
            precise = bool(utc) and precision in _PRECISE
            if not precise:
                reason += " The record lacks a reliable UTC second."
            if len(variants) > 1:
                reason += " Copies of this channel record disagree on the transition or its timing."
            findings.append({
                "finding_id": "f-" + sha256(identity.encode()).hexdigest()[:16],
                "action": action, "host": host, "peer": "", "object": "workstation",
                "utc": utc, "precision": precision, "rule_version": RULE_VERSION,
                "assessment": "single-source" if precise and len(variants) == 1 else "unresolved",
                "rationale": reason, "event_ids": ids, "conflicts": sorted(citations - copies),
            })
    return sorted(findings, key=lambda f: (f["utc"] is None, f["utc"], f["finding_id"]))
