"""Infer application launches from normalized process and Prefetch observations."""

from bisect import bisect_left, bisect_right
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json


RULE_VERSION = "launch-1"
WINDOW_SECONDS = 5
_WINDOW = timedelta(seconds=WINDOW_SECONDS)
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_SOURCES = {"shell_launch": "windows", "child_start": "windows",
            "other_start": "windows", "prefetch_run": "disk"}


def _finding(anchor, assessment, reason, support=(), conflicts=()):
    action = "application_launch"
    # The same anchor keeps its identifier when a supporting source is omitted.
    key = json.dumps([RULE_VERSION, action, anchor["event_id"]], separators=(",", ":"))
    return {
        "finding_id": "f-" + sha256(key.encode()).hexdigest()[:16],
        "action": action, "host": anchor["host"], "peer": "", "object": anchor["object"],
        "utc": anchor["utc"], "precision": anchor["precision"], "assessment": assessment,
        "rule_version": RULE_VERSION, "rationale": reason,
        "event_ids": sorted([anchor["event_id"], *support]), "conflicts": sorted(conflicts),
    }


def _group(events):
    shells, context, runs, times = [], [], [], {}
    for key, event in events.items():
        if event["utc"] and event["precision"] in {"second", "millisecond", "microsecond", "nanosecond"}:
            times[key] = datetime.fromisoformat(event["utc"]) - _EPOCH
        if event["kind"] == "shell_launch":
            shells.append(key)
        elif event["kind"] == "prefetch_run":
            runs.append(key)
        elif key in times:
            context.append(key)

    def index(ids):
        return sorted((times[key], key) for key in ids if key in times)

    def nearby(records, stamp):
        lo = bisect_left(records, stamp - _WINDOW, key=lambda pair: pair[0])
        hi = bisect_right(records, stamp + _WINDOW, key=lambda pair: pair[0])
        return records[lo:hi]

    launches, background = index(shells), index(context)
    supported = defaultdict(list)
    clusters = []
    for stamp, run in index(runs):
        candidates = nearby(launches, stamp)
        if candidates:
            distance = min(abs(t - stamp) for t, _ in candidates)
            nearest = [key for t, key in candidates if abs(t - stamp) == distance]
            if len(nearest) == 1:
                supported[nearest[0]].append(run)
            else:
                yield _finding(events[run], "unresolved",
                               "Prefetch is equally close to multiple shell launches. "
                               "It cannot identify which launch produced the trace.", conflicts=nearest)
            continue
        alternatives = [key for _, key in nearby(background, stamp)]
        if alternatives:
            yield _finding(events[run], "unresolved",
                           "A child or background process within five seconds could explain this "
                           "Prefetch execution. A separate launch cannot be established.",
                           conflicts=alternatives)
            continue
        # Compare against the first run, never the previous member of the cluster.
        if not clusters or stamp - times[clusters[-1][0]] > _WINDOW:
            clusters.append([])
        clusters[-1].append(run)

    for key in shells:
        support = supported[key]
        reason = "Windows recorded a shell-initiated process start. Its timestamp anchors the launch."
        if support:
            reason += " Prefetch also records execution on this host within five seconds."
        yield _finding(events[key], "corroborated" if support else "single-source", reason, support)

    # Coarse or absent times cannot justify either a temporal join or a cluster.
    clusters.extend([key] for key in runs if key not in times)
    for anchor, *support in clusters:
        yield _finding(events[anchor], "single-source",
                       "Prefetch records execution. It does not establish user intent. "
                       "The first recorded run anchors this launch candidate.", support)


def infer(events):
    """Keep process context separate from direct evidence of a launch."""
    groups = defaultdict(dict)
    for event in events:
        if (_SOURCES.get(event["kind"]) != event["source"] or not event["object"]
                or event.get("time_meaning") in {"snapshot", "collection", "acquisition"}):
            continue
        groups[event["host"], event["object"]][event["event_id"]] = event
    return sorted((finding for group in groups.values() for finding in _group(group)),
                  key=lambda f: (f["utc"] is None, f["utc"], f["finding_id"]))
