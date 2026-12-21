"""Exploratory Windows state transitions on two additional Westminster sessions."""

import csv
from datetime import date
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from . import acquire, westminster
from .. import protocol, transitions
from ..pipeline import canonical, digest, now, reconstruct, write
from ..review import review
from ..scoring import score


REGISTRY = Path(__file__).with_suffix(".json")
PINS = json.loads(REGISTRY.read_bytes())
PIN_SHA = "049b730ca2d9843e7f6dd5019a46fd139909981bd9b3e61e2688668b32fd4bab"
TASKS = {"s6": {"A03": "workstation_lock", "A05": "workstation_unlock"},
         "s10": {"A01": "power_request", "A03": "os_start"}}
TITLES = {"s6": "Workstation lock and unlock", "s10": "Power request and OS start"}
LIMITS = [
    "Exploratory comparison on a shared Windows VM. Published timing notes were known in advance.",
    "The latest UTC day includes setup and teardown. Extra records can reflect actual transitions.",
    "One Windows export supplies these observations. The guest diary gives intervals, not exact instants.",
]
NOTES = {
    "s6": "Sign-in and sign-out rows have retrospective bounds. Only lock and unlock are in scope.",
    "s10": "The study reports host and guest clock disagreement. OS start is a proxy for power on. "
           "The power request can indicate shutdown or restart. No clock correction was fitted.",
}


def reference(slug, role):
    pin = PINS[slug][role]
    title = "Windows event export" if role == "events" else "Guest action diary"
    return {"url": westminster.BASE + pin["path"], "title": title, "sha256": pin["sha256"],
            "description": f"Abbas (2026) · University of Westminster · {slug.upper()} · {title}"}


def project(slug, blob):
    """Choose the day before filtering. Do not copy account names, payloads or host identifiers."""
    fields = {"EventId", "EventRecordId", "TimeCreated", "Provider", "Channel"}
    latest, selected = "", []
    for line, row in westminster._rows(blob, fields):
        stamp = row["TimeCreated"].replace(" ", "T") + "Z"
        day = date.fromisoformat(stamp[:10]).isoformat()
        if day < latest:
            continue
        if day > latest:
            latest, selected = day, []
        key = row["Channel"], row["Provider"], int(row["EventId"])
        if transitions.ACTIONS.get(key) not in TASKS[slug].values():
            continue
        selected.append({"kind": "windows_transition", "object": "workstation", "timestamp": stamp,
                         "details": {"input_key": "events", "source_locator": f"line:{line}",
                                     "channel": key[0], "provider": key[1], "event_id": key[2],
                                     "record_id": int(row["EventRecordId"])}})
    if not latest:
        raise ValueError("Empty Windows event export")
    return latest, selected


def _freeze(folder, slug, cache, download):
    ref = reference(slug, "events")
    day, rows = project(slug, acquire(ref, cache, download))
    directory = folder / "evidence"
    directory.mkdir(parents=True)
    file = directory / "windows.jsonl"
    write(file, "".join(canonical(row) + "\n" for row in rows))
    entry = {"evidence_id": "WINDOWS-01", "source": "windows", "host": westminster.HOST,
             "path": file.name, "format": "jsonl", "size_bytes": file.stat().st_size,
             "sha256": digest(file), "collected_at": now(), "collector": ref["title"]}
    manifest = directory / "manifest.json"
    write(manifest, canonical({"case_id": "PUBLIC-" + slug.upper(), "kind": "public", "title": TITLES[slug],
                               "provenance": [ref], "evidence": [entry],
                               "limitations": [*LIMITS, NOTES[slug], "Event date in UTC · " + day]}) + "\n")
    meta = reconstruct(manifest, folder / "run", launch_rule="intent-1")
    if meta["event_count"] != len(rows) or meta["evidence"][0]["rejected"]:
        raise ValueError("Incomplete transition projection")
    return meta


def labels(slug, blob):
    """Require exactly one complete start/end pair for each selected task."""
    output = StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(("action_id", "action", "host", "peer", "object", "utc", "end_utc"))
    remaining, pending = dict(TASKS[slug]), None
    for _, row in westminster._rows(blob, {"Action", "Phase", "UTC"}):
        task = row["Action"]
        if task not in TASKS[slug]:
            continue
        if row["Phase"] == "start" and task in remaining and not pending:
            pending = task, westminster._bound(row["UTC"], True)
        elif row["Phase"] == "end" and pending and pending[0] == task:
            writer.writerow((slug + "-" + task, remaining.pop(task), westminster.HOST, "", "workstation",
                             pending[1], westminster._bound(row["UTC"], False)))
            pending = None
        else:
            raise ValueError("Unexpected transition diary sequence")
    if remaining:
        raise ValueError("Incomplete transition diary")
    return output.getvalue()


def build(out: Path, cache: Path, download=False):
    if out.exists() or out.is_symlink():
        raise ValueError("Choose a new comparison folder")
    if PINS != json.loads(protocol._check(REGISTRY, PIN_SHA)):
        raise ValueError("Changed transition study sources")
    out.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=out.parent, prefix=".transitions-") as stage:
        root = Path(stage) / "sessions"
        meta = {s: _freeze(root / s, s, cache, download) for s in TASKS}
        results = {}
        for slug in TASKS:
            folder = root / slug
            key = folder / "actions.csv"
            ref = reference(slug, "logger")
            write(key, labels(slug, acquire(ref, cache, download)))
            result = score(folder / "run", key)
            audit = review(folder / "run", folder / "review.md", truth=key)
            results[slug] = {"total": result["total"], "matched": result["matched"], "missed": result["missed"],
                             "false_positives": len(result["false_positives"]), "unresolved": len(result["unresolved"]),
                             "precision": result["precision"], "same_second": result["same_second"], "audit": audit,
                             "note": NOTES[slug], "diary": ref, "truth_sha256": result["truth_sha256"],
                             "timeline_sha256": meta[slug]["outputs"]["timeline.csv"],
                             "findings_sha256": meta[slug]["outputs"]["findings.json"]}
        report = {"timing": "interval", "rule": transitions.RULE_VERSION, "limitations": LIMITS, "cases": results}
        write(root / "results.json", canonical(report) + "\n")
        root.rename(out)
    return report
