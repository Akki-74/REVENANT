"""Deterministic, evidence-only rules for a normalized REVENANT case.

All comparisons use corrected UTC. The file rules expect an explicit client,
server and object. A generic filesystem timestamp is not a completed write.
"""

from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json


RULE_VERSION = "1.0"
WINDOW_SECONDS = 5
_WINDOW = timedelta(seconds=WINDOW_SECONDS)
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_SOURCES = {
    "document_open": "windows",
    "save_request": "windows",
    "connection": "network",
    "file_write": "disk",
    "process_start": "windows",
    "process_close": "windows",
    "process_snapshot": "memory",
}


@dataclass(frozen=True)
class _Observation:
    kind: str
    host: str
    peer: str
    object: str
    utc: str | None
    precision: str
    pid: int | None
    ids: tuple[str, ...]

    @property
    def precise(self) -> bool:
        return bool(self.utc) and self.precision in {
            "second", "millisecond", "microsecond", "nanosecond"
        }

    @property
    def time(self) -> timedelta:
        # Relative arithmetic also works within five seconds of year 1 or 9999.
        return datetime.fromisoformat(self.utc) - _EPOCH


def _observations(events):
    """Coalesce indistinguishable observations while keeping every citation."""
    groups = defaultdict(set)
    for event in events:
        kind = event["kind"]
        if _SOURCES.get(kind) != event["source"] or not event["object"]:
            continue
        if kind != "process_snapshot" and event.get("time_meaning") in {
            "snapshot", "collection", "acquisition"
        }:
            continue
        host, peer, pid = event["host"], "", None
        if kind in {"file_write", "save_request", "connection"}:
            peer = event["details"].get("peer")
            if not isinstance(peer, str) or not peer.strip() or peer == host:
                continue
            # Disk records describe the server's view. Report the client first.
            if kind == "file_write":
                host, peer = peer, host
        if kind.startswith("process_"):
            value = event["details"].get("pid")
            if type(value) is int and value >= 0:
                pid = value
        key = kind, host, peer, event["object"], event["utc"], event["precision"], pid
        groups[key].add(event["event_id"])
    for key, ids in groups.items():
        yield _Observation(*key, tuple(sorted(ids)))


def _ids(records):
    return sorted({event_id for record in records for event_id in record.ids})


def _finding(anchor, rationale, *, action=None, assessment="single-source",
             support=(), conflicts=()):
    action = action or anchor.kind
    identity = json.dumps([RULE_VERSION, action, anchor.ids], separators=(",", ":"))
    return {
        "finding_id": "f-" + sha256(identity.encode()).hexdigest()[:16],
        "action": action,
        "host": anchor.host,
        "peer": anchor.peer,
        "object": anchor.object,
        "utc": anchor.utc,
        "precision": anchor.precision,
        "assessment": assessment,
        "rationale": rationale,
        "rule_version": RULE_VERSION,
        "event_ids": _ids([anchor, *support]),
        "conflicts": _ids(conflicts),
    }


def _process_findings(records):
    """A snapshot can support execution strictly inside one observed lifetime."""
    boundaries = [r for r in records if r.kind != "process_snapshot"]
    snapshots = [r for r in records if r.kind == "process_snapshot" and r.precise]
    times = [r.time for r in snapshots]
    for i, record in enumerate(boundaries):
        if record.kind == "process_close":
            yield _finding(record, "Windows recorded the process exit on this host.")
            continue
        reason = "Windows recorded the process start on this host."
        if record.pid is None or not record.precise or i + 1 >= len(boundaries):
            yield _finding(record, reason)
            continue
        end = boundaries[i + 1]
        # A tie at either boundary cannot establish which lifetime came first.
        if (end.kind != "process_close" or not end.precise or record.object != end.object
                or (i and boundaries[i - 1].utc == record.utc)
                or (i + 2 < len(boundaries) and boundaries[i + 2].utc == end.utc)):
            yield _finding(record, reason)
            continue
        inside = snapshots[bisect_right(times, record.time):bisect_left(times, end.time)]
        support = [s for s in inside if s.object == record.object]
        conflicts = [s for s in inside if s.object != record.object]
        if conflicts:
            yield _finding(
                record, reason + " A snapshot associates this PID with another image "
                "during the proposed lifetime. Process identity remains uncertain.",
                assessment="unresolved", support=[*support, end], conflicts=conflicts,
            )
        elif support:
            yield _finding(
                record, reason + " A memory snapshot confirms the same host, PID and image "
                "between start and exit. The start time comes from Windows.",
                assessment="corroborated", support=[*support, end],
            )
        else:
            yield _finding(record, reason)


def _save_findings(records):
    """Work within one (client, server, object) group in chronological order."""
    requests = [r for r in records if r.kind == "save_request"]
    writes = [r for r in records if r.kind == "file_write"]
    connections = [r for r in records if r.kind == "connection"]
    timed_requests = [r for r in requests if r.precise]
    timed_links = [r for r in connections if r.precise]
    request_times = [r.time for r in timed_requests]
    link_times = [r.time for r in timed_links]
    candidates = {}
    alternatives = defaultdict(list)
    used_links = set()

    def links_near(anchor):
        if not anchor.precise:
            return []
        lo = bisect_left(link_times, anchor.time - _WINDOW)
        # A later connection may follow a request, but cannot explain a write
        # which has already completed.
        latest = anchor.time if anchor.kind == "file_write" else anchor.time + _WINDOW
        hi = bisect_right(link_times, latest)
        links = timed_links[lo:hi]
        used_links.update(links)
        return links

    # A request must precede the write or share its recorded instant. Never
    # choose an arbitrary winner when a single request fits multiple writes.
    for write in writes:
        if not write.precise:
            continue
        lo = bisect_left(request_times, write.time - _WINDOW)
        hi = bisect_right(request_times, write.time)
        candidates[write] = timed_requests[lo:hi]
        for request in candidates[write]:
            alternatives[request].append(write)

    for write in writes:
        matches = candidates.get(write, [])
        links = links_near(write)
        if len(matches) > 1 or any(len(alternatives[r]) > 1 for r in matches):
            others = [w for r in matches for w in alternatives[r] if w != write]
            yield _finding(
                write, "Several request and write pairings fit the time window. "
                "Attribution to a specific save remains uncertain.",
                action="file_save", assessment="unresolved",
                support=links, conflicts=[*matches, *others],
            )
            continue
        reason = "The server recorded a completed file write. Its timestamp anchors the save."
        if matches:
            reason += f" A unique request matches both hosts and the file within {WINDOW_SECONDS}s."
        if links:
            reason += " Network activity confirms contact between the same hosts for this file."
        yield _finding(
            write, reason, action="file_save", support=matches + links,
            assessment="corroborated" if matches or links else "single-source",
        )

    for request in requests:
        if request not in alternatives:
            yield _finding(
                request, "A save was requested. No completed server write can be linked "
                "to it. The displayed time belongs to the request.",
                action="file_save", assessment="unresolved", support=links_near(request),
            )
    for link in connections:
        if link not in used_links:
            yield _finding(
                link, "A connection alone cannot establish a completed save. "
                "The displayed time belongs to the connection.",
                action="file_save", assessment="unresolved",
            )


def correlate(events: list[dict]) -> list[dict]:
    """Return stable, cited findings. Unknown event types stay in the timeline."""
    findings = []
    processes = defaultdict(list)
    transfers = defaultdict(list)
    observations = sorted(_observations(events), key=lambda r: (r.utc is None, r.utc, r.ids))
    for record in observations:
        if record.kind == "document_open":
            findings.append(_finding(record, "Windows recorded the document open on this host."))
        elif record.kind.startswith("process_"):
            processes[record.host, record.pid].append(record)
        else:
            transfers[record.host, record.peer, record.object].append(record)
            if record.kind == "connection":
                findings.append(_finding(record, "Network evidence records contact between these hosts."))
    for group in processes.values():
        findings.extend(_process_findings(group))
    for group in transfers.values():
        findings.extend(_save_findings(group))
    return sorted(findings, key=lambda f: (f["utc"] is None, f["utc"], f["finding_id"]))
