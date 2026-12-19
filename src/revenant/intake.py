"""Verify a complete evidence set before normalizing any included observation."""

import hashlib
import json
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
    _iso(_text(entry, "collected_at"))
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
            prepared[key] = _prepare(path.parent, entry, omit)
        except (OSError, ValueError, RuntimeError) as exc:
            raise ValueError(f"{key}: {exc}") from exc

    events, rejections = [], []
    for key, (item, data) in prepared.items():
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
                except (ValueError, OverflowError, RecursionError) as exc:
                    rejections.append({"evidence_id": key, "locator": locator, "reason": str(exc)})
                    item["rejected"] += 1
                else:
                    events.append(event)
                    item["accepted"] += 1
        except ValueError as exc:
            raise ValueError(f"{key}: {exc}") from exc
    events.sort(key=lambda e: (e["utc"] is None, e["utc"], e["event_id"]))
    return {"case_id": case_id, "title": title, "kind": kind, "provenance": provenance,
            "limitations": limitations, "evidence": [p[0] for p in prepared.values()],
            "events": events, "rejections": rejections}
