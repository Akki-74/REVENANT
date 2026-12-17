"""Readers for small, sanitized structured exports. No live acquisition."""

import csv
import io
import json
from decimal import Decimal, InvalidOperation


PROFILES = {"windows": "windows", "plaso": "disk", "volatility": "memory", "flow": "network"}


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key {key!r}")
        result[key] = value
    return result


def decode_json(text: str):
    value = json.loads(text, object_pairs_hook=_unique)
    # Reject non-finite numbers and unpaired surrogates before report generation.
    json.dumps(value, allow_nan=False, ensure_ascii=False).encode("utf-8")
    return value


def records(data: bytes, fmt: str):
    """Yield a locator and either a row, a blank (None), or a parsing error."""
    stream = io.BytesIO(data.removeprefix(b"\xef\xbb\xbf"))
    if fmt == "jsonl":
        for number, line in enumerate(stream, 1):
            locator = f"line:{number}"
            if not line.strip():
                yield locator, None
                continue
            try:
                row = decode_json(line.decode("utf-8"))
                if not isinstance(row, dict):
                    raise ValueError("expected a JSON object")
            except (ValueError, RecursionError) as exc:
                yield locator, exc
            else:
                yield locator, row
        return

    reader = csv.reader(io.TextIOWrapper(stream, encoding="utf-8", newline=""), strict=True)
    try:
        columns = next(reader, [])
        if not columns or not all(columns) or len(set(columns)) != len(columns):
            raise ValueError("missing or duplicate CSV header")
        for fields in reader:
            # csv.reader counts physical lines, including quoted multiline fields.
            locator = f"line:{reader.line_num}"
            if not fields:
                yield locator, None
            elif len(fields) != len(columns):
                yield locator, ValueError("CSV column count differs from header")
            else:
                yield locator, dict(zip(columns, fields))
    except csv.Error as exc:
        raise ValueError(f"invalid CSV near line {reader.line_num}: {exc}") from exc


def _required(row, key):
    value = row.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"expected nonempty {key}")
    return value


def adapt(row: dict, item: dict) -> dict:
    """Map documented export columns. Never infer completion from metadata."""
    profile = item.get("profile", "canonical")
    if profile == "canonical":
        if item["format"] == "csv":
            row["timestamp"] = row.get("timestamp") or None
            row["details"] = decode_json(row.get("details") or "{}")
        return row

    result = {"details": row}
    if profile == "windows":
        if row.get("MachineName", item["host"]) != item["host"]:
            raise ValueError("MachineName differs from evidence host")
        if row.get("RecordId") in (None, ""):
            raise ValueError("missing RecordId")
        result.update(kind="windows_event", object=_required(row, "LogName"),
                      timestamp=row.get("TimeCreated"), time_meaning="logged")
    elif profile == "plaso":
        result.update(kind="disk_artifact", object=_required(row, "display_name"),
                      timestamp=row.get("timestamp"), time_meaning=_required(row, "timestamp_desc"))
    elif profile == "volatility":
        pid = str(row.get("PID"))
        if not pid.isdecimal():
            raise ValueError("invalid PID")
        result.update(kind="process_snapshot", object=_required(row, "ImageFileName"),
                      timestamp=item.get("snapshot_at"), time_meaning="snapshot",
                      details={**row, "pid": int(pid)})
    elif profile == "flow":
        _required(row, "id.orig_h")
        _required(row, "id.resp_h")
        result.update(kind="flow", object=_required(row, "uid"),
                      timestamp=row.get("ts"), time_meaning="flow_start")
    return result


def epoch_microseconds(raw, profile: str) -> int:
    """Plaso input is in microseconds. Flow input is in seconds."""
    try:
        value = Decimal(str(raw))
    except InvalidOperation as exc:
        raise ValueError("invalid epoch timestamp") from exc
    if not value.is_finite() or not -20 <= value.adjusted() <= 18:
        raise ValueError("epoch timestamp out of range")
    if profile == "flow":
        value *= 1_000_000
    if value != value.to_integral_value():
        raise ValueError("expected whole epoch microseconds")
    return int(value)
