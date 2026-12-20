"""Readers for small, sanitized structured exports. No live acquisition."""

import csv
import io
import json
import re
from datetime import datetime
from decimal import Decimal, InvalidOperation


_SNAPSHOTS = {
    "volatility_thread": ("thread_snapshot", {"TID"}),
    "volatility_region": ("memory_region_snapshot", {"RegionId", "Size"}),
    "volatility_module": ("module_snapshot", {"Name", "Size"}),
    "volatility_connection": ("connection_snapshot", {"Proto", "LocalAlias", "RemoteAlias", "State"}),
}
_METADATA_TIMES = {"CreateTime", "ExitTime", "LoadTime"}
PROFILES = {"windows": "windows", "plaso": "disk", "volatility": "memory", "flow": "network"}
PROFILES.update(dict.fromkeys(_SNAPSHOTS, "memory"))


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


def _alias(row, field):
    value = _required(row, field)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", value):
        raise ValueError(f"expected a short alias in {field}")
    return value


def _number(row, field, maximum):
    value = str(row.get(field))
    if not re.fullmatch(r"[0-9]{1,20}", value) or int(value) > maximum:
        raise ValueError(f"invalid {field}")
    return int(value)


def _snapshot(row, item, profile):
    """Retain only the documented projection. Snapshot state never anchors an action."""
    kind, fields = _SNAPSHOTS[profile]
    if row.keys() - fields - {"PID"} - _METADATA_TIMES:
        raise ValueError("unexpected column in sanitized memory projection")
    for key in sorted(_METADATA_TIMES):
        if row.get(key) not in (None, ""):
            try:
                datetime.fromisoformat(_required(row, key))
            except ValueError as exc:
                raise ValueError(f"invalid {key}") from exc
    image = _alias(item, "image_id" if "image_id" in item else "evidence_id")
    pid = _number(row, "PID", 2**32 - 1)
    details = {**row, "pid": pid, "image_id": image}
    if profile == "volatility_thread":
        details["tid"] = _number(row, "TID", 2**32 - 1)
        name = f"Thread {details['tid']}"
    elif profile == "volatility_region":
        name = _alias(row, "RegionId")
    elif profile == "volatility_module":
        name = _required(row, "Name")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", name):
            raise ValueError("expected a module basename or alias")
    else:
        protocol = _alias(row, "Proto")
        local, remote = _alias(row, "LocalAlias"), _alias(row, "RemoteAlias")
        if "State" in row:
            _alias(row, "State")
        name = f"{protocol} {local} → {remote}"
    if profile == "volatility_region" or "Size" in row:
        if not _number(row, "Size", 2**64 - 1):
            raise ValueError("expected positive Size in bytes")
    return {"kind": kind, "object": name, "timestamp": item.get("snapshot_at"),
            "time_meaning": "snapshot", "details": details}


def adapt(row: dict, item: dict) -> dict:
    """Map documented export columns. Never infer completion from metadata."""
    profile = item.get("profile", "canonical")
    if profile == "canonical":
        if item["format"] == "csv":
            row["timestamp"] = row.get("timestamp") or None
            row["details"] = decode_json(row.get("details") or "{}")
        return row

    if profile in _SNAPSHOTS:
        return _snapshot(row, item, profile)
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
        # Preserve the supplied artifact family without upgrading an inventory
        # entry, navigation record or file timestamp into an execution claim.
        family = row.get("artifact_type")
        if family:
            family = _required(row, "artifact_type").casefold()
            if family in {"registry", "userassist", "shellbags", "ntfs", "prefetch", "amcache", "shimcache"}:
                result["kind"] = family + ("_inventory" if family in {"amcache", "shimcache"} else "_artifact")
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
