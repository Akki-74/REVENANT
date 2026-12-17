"""Store a run once. CLI, dashboard and CSV exports share the same queries."""

import csv
import io
import json
from datetime import datetime, timezone
from pathlib import Path

import duckdb

FIELDS = ("event_id", "utc", "host", "source", "kind", "object", "evidence_id", "locator",
          "raw_time", "precision", "time_meaning", "clock_offset_ms", "details")
JSON_FIELDS = ("details", "raw_time")


def canonical(data) -> str:
    return json.dumps(data, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":"))


def build_db(root: Path, events: list[dict], findings: list[dict]):
    with duckdb.connect(str(root / "case.duckdb")) as db:
        db.execute("""CREATE TABLE events (
            event_id VARCHAR PRIMARY KEY, utc VARCHAR, host VARCHAR, source VARCHAR,
            kind VARCHAR, object VARCHAR, evidence_id VARCHAR, locator VARCHAR,
            raw_time JSON, "precision" VARCHAR, time_meaning VARCHAR,
            clock_offset_ms BIGINT, details JSON)""")
        db.execute("""CREATE TABLE citations (
            event_id VARCHAR REFERENCES events(event_id),
            finding_id VARCHAR, assessment VARCHAR, relation VARCHAR)""")
        if events:
            rows = [[canonical(e[k]) if k in JSON_FIELDS else e[k] for k in FIELDS] for e in events]
            db.executemany("INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
        refs = [(event_id, f["finding_id"], f["assessment"], relation)
                for f in findings for relation in ("event_ids", "conflicts")
                for event_id in f[relation]]
        if refs:
            db.executemany("INSERT INTO citations VALUES (?,?,?,?)", refs)
        db.execute("COPY (SELECT * FROM events ORDER BY utc NULLS LAST, event_id) TO ? (FORMAT PARQUET)",
                   [str(root / "events.parquet")])


def iso_filter(value: str) -> str:
    stamp = datetime.fromisoformat(value)
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return stamp.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def query(root: Path, *, host="", source="", assessment="", q="", start="", end="",
          event_id="", limit=None, offset=0) -> dict:
    where, args = [], []
    for column, value in (("host", host), ("source", source), ("event_id", event_id)):
        if value:
            where.append(column + " = ?")
            args.append(value)
    if assessment:
        where.append("event_id IN (SELECT event_id FROM citations WHERE assessment = ?)")
        args.append(assessment)
    if q:
        where.append("""contains(lower(concat_ws(' ', event_id, evidence_id, locator, host,
                     source, kind, object, details::VARCHAR)), lower(?))""")
        args.append(q)
    if start and end and iso_filter(start) > iso_filter(end):
        raise ValueError("Start must precede end")
    for op, value in ((">=", start), ("<=", end)):
        if value:
            where.append("utc " + op + " ?")
            args.append(iso_filter(value))
    selection = " FROM events" + (" WHERE " + " AND ".join(where) if where else "")
    with duckdb.connect(str(root / "case.duckdb"), read_only=True) as db:
        total = db.execute("SELECT count(*)" + selection, args).fetchone()[0]
        sql = "SELECT *" + selection + " ORDER BY utc NULLS LAST, event_id"
        if limit is not None:
            sql += " LIMIT ? OFFSET ?"
            args += [limit, offset]
        rows = db.execute(sql, args).fetchall()
    items = []
    for row in rows:
        item = dict(zip(FIELDS, row, strict=True))
        for key in JSON_FIELDS:
            item[key] = json.loads(item[key])
        items.append(item)
    return {"total": total, "items": items}


def csv_text(items: list[dict]) -> str:
    def cell(value):
        if isinstance(value, dict):
            return canonical(value)
        if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
            return "'" + value  # keep evidence text inert when opened in a spreadsheet
        return value

    stream = io.StringIO(newline="")
    writer = csv.writer(stream, lineterminator="\n")
    writer.writerow(FIELDS)
    for item in items:
        writer.writerow(cell(item[k]) for k in FIELDS)
    return stream.getvalue()
