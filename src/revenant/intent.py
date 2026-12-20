"""Conservative launch candidates. Evidence of execution cannot prove user intent."""

from bisect import bisect_left, bisect_right
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json


RULE_VERSION = "intent-1"
WINDOW_SECONDS = 5
_WINDOW = timedelta(seconds=WINDOW_SECONDS)
_SECOND = timedelta(seconds=1)
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_SOURCES = {"shell_launch": "windows", "child_start": "windows",
            "other_start": "windows", "prefetch_run": "disk"}


def _identity(event):
    """Match copies across exports by source record, never by PID alone."""
    kind = event["kind"]
    details = event.get("details", {})
    record = details.get("record_id")
    if kind == "prefetch_run" and event["utc"]:
        # Same-time execution traces cannot distinguish individual processes.
        key = None
    elif type(record) in (int, str) and str(record).strip():
        key = (str(record), str(details.get("pid")), str(details.get("parent")))
    else:
        key = event["event_id"]
    return kind, event["utc"], event["precision"], key


def _group(events):
    copies = defaultdict(set)
    for key, event in events.items():
        copies[_identity(event)].add(key)
    refs = {min(ids): sorted(ids) for ids in copies.values()}

    def finding(key, reason, *, assessment="unresolved", support=(), conflicts=()):
        anchor = events[key]
        action = "application_launch"
        identity = json.dumps([RULE_VERSION, action, key], separators=(",", ":"))
        return {
            "finding_id": "f-" + sha256(identity.encode()).hexdigest()[:16],
            "action": action, "host": anchor["host"], "peer": "", "object": anchor["object"],
            "utc": anchor["utc"], "precision": anchor["precision"], "assessment": assessment,
            "rule_version": RULE_VERSION, "rationale": reason,
            "event_ids": sorted(i for k in (key, *support) for i in refs[k]),
            "conflicts": sorted(i for k in conflicts for i in refs[k]),
        }

    shells, runs, starts = defaultdict(list), [], []
    for key in refs:
        event = events[key]
        kind = event["kind"]
        if not event["utc"] or event["precision"] not in {"second", "millisecond", "microsecond", "nanosecond"}:
            if kind in {"shell_launch", "prefetch_run"}:
                yield finding(key, "Execution evidence has no reliable second. A distinct user launch is unresolved.")
            continue
        stamp = datetime.fromisoformat(event["utc"]) - _EPOCH
        if kind == "prefetch_run":
            runs.append((stamp, key))
        else:
            starts.append((stamp, key))
            if kind == "shell_launch":
                shells[stamp // _SECOND].append(key)

    starts.sort()
    times = [t for t, _ in starts]
    supported = defaultdict(list)
    for stamp, run in runs:
        lo = bisect_left(times, stamp - _WINDOW)
        hi = bisect_right(times, stamp + _WINDOW)
        nearby = starts[lo:hi]
        if len(nearby) == 1:
            when, key = nearby[0]
            if events[key]["kind"] == "shell_launch" and len(shells[when // _SECOND]) == 1:
                supported[key].append(run)
                continue
        reason = "Prefetch records execution but cannot establish a user launch."
        if nearby:
            reason += " A competing shell, child or background start prevents unique attribution."
        yield finding(run, reason, conflicts=[key for _, key in nearby])

    for bucket in shells.values():
        for key in bucket:
            if len(bucket) > 1:
                yield finding(key, "Distinct shell starts share a UTC second. The number of deliberate "
                              "launches is unknown.", conflicts=[other for other in bucket if other != key])
                continue
            reason = "A shell process started the program. The launch candidate does not establish user intent."
            if supported[key]:
                reason += " Prefetch supports execution within five seconds."
            yield finding(key, reason, support=supported[key],
                          assessment="corroborated" if supported[key] else "single-source")


def infer(events):
    groups = defaultdict(dict)
    for event in events:
        if (_SOURCES.get(event["kind"]) != event["source"] or not event["object"]
                or event.get("time_meaning") in {"snapshot", "collection", "acquisition"}):
            continue
        groups[event["host"], event["object"]][event["event_id"]] = event
    return sorted((finding for group in groups.values() for finding in _group(group)),
                  key=lambda f: (f["utc"] is None, f["utc"], f["finding_id"]))
