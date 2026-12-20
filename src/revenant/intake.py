"""Verify a complete evidence set before normalizing any included observation."""

import hashlib
import json
from decimal import Decimal
from ipaddress import ip_address
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path, PureWindowsPath

from .adapters import PROFILES, adapt, decode_json, epoch_microseconds, records


SOURCES = frozenset(PROFILES.values())
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_STAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}"
    r"(?::(?P<sec>[0-9]{2})(?:\.(?P<fraction>[0-9]{1,9}))?)?"
    r"(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)
_PRECISIONS = ("unknown", "day", "hour", "minute", "second", "millisecond",
               "microsecond", "nanosecond")


def _text(row: dict, key: str) -> str:
    value = row.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"missing or invalid {key}")
    return value


def _fraction_precision(digits: int) -> str:
    if digits == 0:
        return "second"
    return "millisecond" if digits <= 3 else "microsecond" if digits <= 6 else "nanosecond"


def _iso(raw) -> tuple[datetime, str]:
    match = _STAMP.fullmatch(raw) if isinstance(raw, str) else None
    if not match:
        raise ValueError("expected ISO timestamp with Z or numeric time zone")
    precision = _fraction_precision(len(match["fraction"] or "")) if match["sec"] else "minute"
    return datetime.fromisoformat(raw), precision


def _validate_transfers(entry, collected):
    transfers = entry.get("transfers", [])
    if not isinstance(transfers, list):
        raise ValueError("transfers must be an array")
    holder = None
    for item in transfers:
        if not isinstance(item, dict) or item.keys() - {"at", "from", "to", "note"}:
            raise ValueError("invalid transfer fields")
        sender, receiver = _text(item, "from"), _text(item, "to")
        if any(not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", alias)
               for alias in (sender, receiver)):
            raise ValueError("expected custodian aliases for transfer")
        if sender.casefold() == receiver.casefold() or (holder is not None and sender != holder):
            raise ValueError("transfer must continue the chain to a different custodian")
        stamp = _text(item, "at")
        when, precision = _iso(stamp)
        if not stamp.endswith(("Z", "+00:00")) or precision in ("minute", "nanosecond"):
            raise ValueError("transfer requires UTC seconds with at most six fractional digits")
        if when < collected:
            raise ValueError("transfer predates collection or the preceding transfer")
        if "note" in item:
            note = _text(item, "note")
            if not note.isprintable() or len(note) > 240:
                raise ValueError("transfer note must be a single line of at most 240 characters")
        collected, holder = when, receiver


def custody_entries(evidence, began, checked, completed):
    """Declare prior transfers in time order, then record the local handling stages."""
    def base(item):
        return {key: item[key] for key in ("evidence_id", "collector", "sha256")}

    prior = [{**base(item), "stage": "transfer", **transfer}
             for item in evidence for transfer in item.get("transfers", [])]
    for event in sorted(prior, key=lambda row: datetime.fromisoformat(row["at"])):
        if datetime.fromisoformat(event["at"]) > datetime.fromisoformat(began):
            raise ValueError(f"{event['evidence_id']}: transfer follows local receipt")
        yield event
    for stage, at in (("manifest_received", began), ("verification", checked), ("analysis", completed)):
        for item in evidence:
            if stage == "analysis" and item["status"] == "omitted":
                continue
            event = {**base(item), "stage": stage, "at": at}
            if stage != "manifest_received":
                event["status"] = item["status"]
            yield event


def _time(row: dict, item: dict) -> tuple[str | None, str]:
    if "timestamp" not in row:
        raise ValueError("missing timestamp (use null for undated)")
    raw = row["timestamp"]
    if raw is None:
        return None, "unknown"
    profile = item.get("profile")
    if profile in ("plaso", "flow"):
        micros = epoch_microseconds(raw, profile)
        value = _EPOCH + timedelta(microseconds=micros)
        precision = "microsecond" if profile == "plaso" else _fraction_precision(
            len(str(raw).partition(".")[2])
        )
    else:
        value, precision = _iso(raw)
    declared = row.get("precision") or precision
    if declared not in _PRECISIONS or _PRECISIONS.index(declared) > _PRECISIONS.index(precision):
        raise ValueError("invalid or overstated timestamp precision")
    adjusted = value.astimezone(timezone.utc) + timedelta(milliseconds=item["clock_offset_ms"])
    return adjusted.isoformat(timespec="microseconds").replace("+00:00", "Z"), declared


def _address_history(entry):
    """Index supplied assignments for offline flow annotations. End times are exclusive."""
    rows = entry.get("address_history", [])
    if not isinstance(rows, list) or (rows and entry.get("profile") != "flow"):
        raise ValueError("address_history requires a flow export and an array of assignments")
    history = {}
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"address", "host", "start", "end"}:
            raise ValueError("invalid address assignment")
        address = ip_address(_text(row, "address"))
        start, a = _iso(_text(row, "start"))
        end, b = _iso(_text(row, "end"))
        if start >= end or {a, b}.intersection({"minute", "nanosecond"}):
            raise ValueError("address assignment requires ordered bounds with second to microsecond precision")
        history.setdefault(address, []).append((start, end, _text(row, "host")))
    for intervals in history.values():
        intervals.sort()
        if any(begin < previous[1] for previous, (begin, _, _) in zip(intervals, intervals[1:])):
            raise ValueError("overlapping address assignments")
    return history


def _annotate_flow(event, history):
    # The address belongs to a role only if the full recorded precision fits
    # a single assignment. The capture host and raw endpoints stay unchanged.
    details = event["details"]
    if "endpoint_hosts" in details:
        raise ValueError("endpoint_hosts is reserved for time-qualified annotations")
    hosts = {"origin": None, "responder": None}
    if event["utc"] and event["precision"] in {"second", "millisecond", "microsecond"}:
        start = datetime.fromisoformat(event["utc"])
        # Preserve tenths and hundredths even though the UI groups them under milliseconds.
        exponent = Decimal(str(event["raw_time"])).as_tuple().exponent
        if exponent > 0:
            details["endpoint_hosts"] = hosts
            return
        stop = start + timedelta(microseconds=10 ** max(0, 6 + exponent))
        for role, field in (("origin", "id.orig_h"), ("responder", "id.resp_h")):
            try:
                address = ip_address(details[field])
            except ValueError:
                continue  # Keep redacted endpoint names available for review.
            for first, last, alias in history.get(address, ()):
                if first <= start and stop <= last:
                    hosts[role] = alias
                    break
    details["endpoint_hosts"] = hosts


def _prepare(root: Path, entry: dict, omit: set[str]) -> tuple[dict, bytes | None]:
    source = _text(entry, "source")
    if source not in SOURCES:
        raise ValueError(f"unknown source {source!r}")
    fmt = entry.get("format", "jsonl")
    if fmt not in ("jsonl", "csv"):
        raise ValueError("format must be jsonl or csv")
    profile = entry.get("profile", "canonical")
    if profile != "canonical" and (not isinstance(profile, str) or PROFILES.get(profile) != source):
        raise ValueError("profile incompatible with source")
    _text(entry, "host")
    _text(entry, "collector")
    collected, _ = _iso(_text(entry, "collected_at"))
    _validate_transfers(entry, collected)
    if "collection_window" in entry:
        window = entry["collection_window"]
        if not isinstance(window, dict) or set(window) != {"start", "end"}:
            raise ValueError("collection_window requires start and end")
        if _iso(window["start"])[0] > _iso(window["end"])[0]:
            raise ValueError("collection_window ends before it starts")
    if entry.get("snapshot_at") is not None:
        _iso(entry["snapshot_at"])
    offset = entry.get("clock_offset_ms", 0)
    if type(offset) is not int:
        raise ValueError("clock_offset_ms must be an integer")
    size = entry.get("size_bytes")
    if type(size) is not int or size < 0:
        raise ValueError("size_bytes must be a nonnegative integer")
    digest = _text(entry, "sha256").lower()
    if not re.fullmatch("[a-f0-9]{64}", digest):
        raise ValueError("invalid SHA-256")

    relative = _text(entry, "path")
    portable = PureWindowsPath(relative)
    if portable.anchor or portable.is_reserved() or ".." in portable.parts or ":" in relative:
        raise ValueError("expected a relative path inside the case")
    item = dict(entry, format=fmt, clock_offset_ms=offset, read=0, accepted=0, rejected=0,
                skipped=0, skip_reasons={}, status="omitted")
    if source in omit:
        return item, None
    target = (root / relative).resolve()
    if not target.is_relative_to(root):
        raise ValueError("path resolves outside the case")
    if not target.is_file():
        raise ValueError(f"missing evidence file {relative!r}")
    # Parse the same immutable bytes we verified, regardless of later file changes.
    data = target.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("SHA-256 mismatch")
    if len(data) != size:
        raise ValueError("size_bytes mismatch")
    item["status"] = "verified"
    return item, data


def _event(case_id: str, item: dict, locator: str, row: dict) -> dict:
    row = adapt(row, item)
    details = row.get("details", {})
    if not isinstance(details, dict):
        raise ValueError("details must be an object")
    utc, precision = _time(row, item)
    default = "snapshot" if item["source"] == "memory" else "action"
    meaning = row.get("time_meaning") or default
    if not isinstance(meaning, str):
        raise ValueError("time_meaning must be a string")
    identity = json.dumps([case_id, item["evidence_id"], locator, 0], separators=(",", ":"))
    return {
        "event_id": "ev-" + hashlib.sha256(identity.encode()).hexdigest()[:24],
        "evidence_id": item["evidence_id"], "host": item["host"], "source": item["source"],
        "locator": locator, "kind": _text(row, "kind"), "object": _text(row, "object"),
        "details": details, "raw_time": row["timestamp"], "utc": utc,
        "precision": precision, "time_meaning": meaning, "clock_offset_ms": item["clock_offset_ms"],
    }


def load_case(path: Path, omit: set[str] | None = None) -> dict:
    """Return verified evidence metadata, ordered observations, and rejected records."""
    path = Path(path).resolve()
    try:
        manifest = decode_json(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError, RecursionError) as exc:
        raise ValueError(f"cannot load manifest {path.name}: {exc}") from exc
    if not isinstance(manifest, dict):
        raise ValueError("case manifest must be a JSON object")
    case_id = _text(manifest, "case_id")
    title = _text(manifest, "title")
    kind = manifest.get("kind", "local")
    provenance = manifest.get("provenance", [])
    limitations = manifest.get("limitations", [])
    if kind not in ("synthetic", "public", "local", "lab"):
        raise ValueError("Invalid case kind")
    if not isinstance(limitations, list) or not all(isinstance(x, str) for x in limitations):
        raise ValueError("Expected a list of limitations")
    unavailable = manifest.get("unavailable", [])
    if not isinstance(unavailable, list):
        raise ValueError("Expected an array of unavailable sources")
    if not isinstance(provenance, list) or (kind == "public" and not provenance):
        raise ValueError("Expected source metadata for public case")
    for reference in provenance:
        if (not isinstance(reference, dict) or not _text(reference, "url").startswith("https://")
                or not re.fullmatch("[a-f0-9]{64}", _text(reference, "sha256"))):
            raise ValueError("Invalid provenance entry")
        for name in ("title", "description"):
            _text(reference, name)
    entries = manifest.get("evidence")
    if not isinstance(entries, list) or not entries:
        raise ValueError("expected nonempty evidence list")
    omit = set(omit or ())
    if omit - SOURCES:
        raise ValueError(f"unknown omitted sources: {sorted(omit - SOURCES)}")

    prepared = {}
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("expected evidence object")
        key = _text(entry, "evidence_id")
        if key in prepared:
            raise ValueError(f"duplicate evidence_id: {key}")
        try:
            prepared[key] = (*_prepare(path.parent, entry, omit), _address_history(entry))
        except (OSError, ValueError, RuntimeError) as exc:
            raise ValueError(f"{key}: {exc}") from exc

    coverage = {(item["host"], item["source"]) for item, _, _ in prepared.values()}
    for gap in unavailable:
        if not isinstance(gap, dict) or set(gap) != {"host", "source", "reason"}:
            raise ValueError("Unavailable source requires host, source and reason")
        host, source = _text(gap, "host"), _text(gap, "source")
        if source not in SOURCES or (host, source) in coverage:
            raise ValueError("Unknown or contradictory unavailable source")
        coverage.add((host, source))
        limitations.append(f"Unavailable · {host} · {source} · {_text(gap, 'reason')}")
    for item, _, _ in prepared.values():
        if window := item.get("collection_window"):
            limitations.append(f"Collection window · {item['evidence_id']} · {window['start']} to {window['end']}")
    events, rejections = [], []
    for key, (item, data, history) in prepared.items():
        if data is None:
            continue
        try:
            for locator, row in records(data, item["format"]):
                item["read"] += 1
                if row is None:
                    item["skipped"] += 1
                    item["skip_reasons"]["blank"] = item["skipped"]
                    continue
                try:
                    if isinstance(row, Exception):
                        raise row
                    event = _event(case_id, item, locator, row)
                    if history:
                        _annotate_flow(event, history)
                except (ValueError, OverflowError, RecursionError) as exc:
                    rejections.append({"evidence_id": key, "locator": locator, "reason": str(exc)})
                    item["rejected"] += 1
                else:
                    events.append(event)
                    item["accepted"] += 1
        except ValueError as exc:
            raise ValueError(f"{key}: {exc}") from exc
    events.sort(key=lambda e: (e["utc"] is None, e["utc"], e["event_id"]))
    return {"case_id": case_id, "title": title, "kind": kind, "provenance": provenance, "unavailable": unavailable,
            "limitations": limitations, "evidence": [p[0] for p in prepared.values()],
            "events": events, "rejections": rejections}
