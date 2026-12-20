"""Bound repeat shell starts without revisiting ambiguous execution evidence."""

from datetime import datetime, timedelta
from hashlib import sha256

from . import intent


RULE_VERSION = "episode-1"
WINDOW_SECONDS = intent.WINDOW_SECONDS
EPISODE_SECONDS = 3
_LIMIT = timedelta(seconds=EPISODE_SECONDS)
_UNKNOWN = {"unknown", "other", "none", "null", "n/a", "na", "unavailable", "unrecorded",
            "not recorded", "not available", "unspecified", "0"}


def _parent(details):
    name = details.get("parent")
    if not isinstance(name, str) or not name.isprintable():
        return None
    name = name.strip().casefold()
    if not any(c.isalnum() for c in name) or name.strip("<>[]()") in _UNKNOWN:
        return None
    # If the source also identifies a particular parent process, keep that distinction.
    return name, str(details.get("parent_pid", ""))


def _episode(members):
    first = members[0]
    # The first intent candidate already has a deterministic anchor independent of Prefetch.
    key = sha256(f"{RULE_VERSION}/{first['finding_id']}".encode()).hexdigest()[:16]
    result = {**first, "finding_id": "f-" + key, "rule_version": RULE_VERSION}
    if len(members) == 1:
        return result

    for field in ("event_ids", "conflicts"):
        result[field] = sorted({key for member in members for key in member[field]})
    start = datetime.fromisoformat(first["utc"])
    offsets = [(datetime.fromisoformat(m["utc"]) - start).total_seconds() for m in members[1:]]
    gaps = ", ".join(f"+{seconds:.6f} s" for seconds in offsets)
    reason = (f"{len(members)} shell starts share the host, program and recorded parent. "
              f"The earliest start anchors one candidate. Later offsets from that start were {gaps}. "
              f"The inclusive {EPISODE_SECONDS}-second window stays fixed at the first start. "
              "Separate launches are possible. The grouping cannot establish user intent.")
    if any(m["assessment"] == "corroborated" for m in members):
        result["assessment"] = "corroborated"
        reason += f" Prefetch supports execution within {WINDOW_SECONDS} seconds of an individual start."
    result["rationale"] = reason
    return result


def infer(events):
    """Group only precise, non-abstaining candidates after attribution and deduplication."""
    rows = list(events)
    parents = {e["event_id"]: _parent(e.get("details", {})) for e in rows
               if e["kind"] == "shell_launch" and e["source"] == "windows"}
    groups, active = [], {}
    for finding in intent.infer(rows):
        # Preserve competing starts, coarse times and ambiguous Prefetch citations exactly.
        if finding["assessment"] == "unresolved":
            groups.append([finding])
            continue
        recorded = {parents[key] for key in finding["event_ids"] if key in parents}
        if len(recorded) != 1 or None in recorded:
            groups.append([finding])
            continue
        key = finding["host"], finding["object"], recorded.pop()
        when = datetime.fromisoformat(finding["utc"])
        if key not in active or when - active[key][0] > _LIMIT:
            groups.append([])
            active[key] = when, groups[-1]
        active[key][1].append(finding)

    return sorted(map(_episode, groups), key=lambda f: (f["utc"] is None, f["utc"], f["finding_id"]))
