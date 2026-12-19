"""Pinned, unwindowed Windows 11 exports and a separately recorded action diary.

Abbas (2026), University of Westminster, scenarios 2, 4, 7, 8 and 9. Only evidence()
reads forensic exports. The benchmark runner calls labels() after freezing every run.
"""

import csv
from datetime import date, datetime, timedelta, timezone
from io import StringIO, TextIOWrapper, BytesIO
import json
from pathlib import Path, PureWindowsPath
import re

from . import acquire
from ..protocol import PLAN
from ..pipeline import canonical, digest, now, write

REVISION = "4786502481cb6de52d4b568c73b1281820390902"
BASE = f"https://raw.githubusercontent.com/dx7er/msc-diss-7csef001w/{REVISION}/"
PINS = json.loads(Path(__file__).with_suffix(".json").read_text(encoding="utf-8"))
SESSIONS = tuple(PINS)
HOLDOUT_PINS = json.loads(Path(__file__).with_name("holdout.json").read_text(encoding="utf-8"))
HOLDOUT = tuple(PLAN["westminster"])
HOST = "WIN11-LAB"
BASELINE = ("notepad.exe", "calc.exe", "chrome.exe", "winrar.exe", "vlc.exe", "notepad++.exe")
APPS = {"s2": BASELINE, "s4": ("helloworld.exe",), "s7": ("notepad++.exe",)}
APPS.update({slug: tuple(tasks.values()) for slug, tasks in PLAN["westminster"].items()})
TITLES = {"s2": "Six desktop applications", "s4": "Portable app launch", "s7": "Editor launch"}
TITLES.update(s8="Shell application launches", s9="Browser launch")
SCOPE = {
    "s8": "Only A01 and A05, the two Start menu launches, are scored. Process arguments are excluded.",
    "s9": "Only A01, the Chrome launch, is scored. Browsing and downloads are outside scope.",
    "s2": "Six applications, three launches each. All 18 logged launch intervals are scored.",
    "s4": "Only A04, the portable HelloWorld launch, is scored. USB attachment and browsing are outside scope.",
    "s7": "Only A01, the Notepad++ launch, is scored. Editing, saving and viewing are outside scope.",
}
LIMITS = [
    "The study reused Windows 11 VM snapshots. These sessions share a baseline and guest clock.",
    "Only the most recent UTC day in the Security process export and the selected programs are analyzed.",
    "Prefetch records execution with second precision. A background process can also leave this trace.",
    "The researcher recorded action windows independently. No exact launch second is known.",
]


def reference(slug, key):
    pin = (HOLDOUT_PINS if slug in HOLDOUT else PINS)[slug][key]
    titles = {"security": "Windows Security · EvtxECmd", "prefetch": "Windows Prefetch · PECmd",
              "logger": "Independent action diary"}
    return {"url": BASE + pin["path"], "sha256": pin["sha256"], "title": titles[key],
            "description": f"Abbas (2026) · University of Westminster · {slug.upper()} · {pin['path'].split('/')[-1]}"}


def _rows(blob, required):
    with TextIOWrapper(BytesIO(blob), encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file, strict=True)
        if not required.issubset(reader.fieldnames or []):
            raise ValueError("Unexpected study CSV header")
        for row in reader:
            if None in row or None in row.values():
                raise ValueError(f"Bad study CSV row ending at line {reader.line_num}")
            yield reader.line_num, row


def _app(name):
    basename = PureWindowsPath(name).name.casefold()
    return "calc.exe" if basename == "calculatorapp.exe" else basename


def _security(blob, apps):
    # The session fence is determined before filtering for programs. No diary times are used.
    fields = {"EventId", "Channel", "Provider", "TimeCreated", "EventRecordId", "Payload"}
    latest, selected = "", []
    for line, row in _rows(blob, fields):
        if (row["Channel"], row["Provider"], row["EventId"]) != (
                "Security", "Microsoft-Windows-Security-Auditing", "4688"):
            continue
        stamp = row["TimeCreated"].replace(" ", "T") + "Z"
        day = date.fromisoformat(stamp[:10]).isoformat()
        if day < latest:
            continue
        if day > latest:
            latest, selected = day, []
        details = {field["@Name"]: field.get("#text", "") for field in
                   json.loads(row["Payload"])["EventData"]["Data"]}
        image = _app(details["NewProcessName"])
        if image not in apps:
            continue
        parent = _app(details.get("ParentProcessName", ""))
        if parent in ("explorer.exe", "sihost.exe"):
            kind = "shell_launch"
        elif parent == image:
            kind = "child_start"
        else:
            kind = "other_start"
        selected.append({
            "kind": kind, "object": image, "timestamp": stamp, "time_meaning": "process creation logged",
            "details": {"input_key": "security", "source_locator": f"line:{line}",
                        "event_id": 4688, "record_id": int(row["EventRecordId"]),
                        "pid": int(details["NewProcessId"], 0),
                        "parent": parent if kind != "other_start" else "other"},
        })
    if not selected:
        raise ValueError("No in-scope Security events on the last recorded day")
    return latest, selected


def _prefetch(blob, apps, day):
    rows = []
    for line, row in _rows(blob, {"RunTime", "ExecutableName"}):
        image = _app(row["ExecutableName"])
        if image in apps and row["RunTime"][:10] == day:
            rows.append({
                "kind": "prefetch_run", "object": image,
                "timestamp": row["RunTime"].replace(" ", "T") + "Z",
                "time_meaning": "Prefetch execution time",
                "details": {"input_key": "prefetch", "source_locator": f"line:{line}"},
            })
    if not rows:
        raise ValueError("No in-scope Prefetch entries on the Security session day")
    return rows


def evidence(slug: str, directory: Path, cache: Path, download: bool) -> Path:
    """Give both sources the same acquisition date and application scope, including ablations."""
    scenario, _, suffix = slug.partition("-")
    apps = APPS[scenario]
    refs = [reference(slug, k) for k in ("security", "prefetch")]
    day, events = _security(acquire(refs[0], cache, download), apps)
    runs = _prefetch(acquire(refs[1], cache, download), apps, day)
    title = TITLES[scenario] + (f" · Run {suffix[-1]}" if suffix else "")
    manifest = {"case_id": "PUBLIC-" + slug.upper(), "title": title, "kind": "public",
                "provenance": refs, "limitations": LIMITS, "evidence": []}
    directory.mkdir()
    for source, data, ref in (("windows", events, refs[0]), ("disk", runs, refs[1])):
        file = directory / (source + ".jsonl")
        write(file, "".join(canonical(row) + "\n" for row in data))
        manifest["evidence"].append({
            "evidence_id": source.upper() + "-01", "source": source, "host": HOST,
            "path": file.name, "format": "jsonl", "size_bytes": file.stat().st_size,
            "sha256": digest(file), "collected_at": now(), "collector": ref["title"],
        })
    path = directory / "manifest.json"
    write(path, canonical(manifest) + "\n")
    return path


def _bound(text, start):
    # The guest logger records 100 ns ticks. Round inwards to the UTC microsecond grid.
    match = re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.(\d{1,7}))?(?:Z|\+00:00)", text)
    if not match:
        raise ValueError("Unexpected logger timestamp")
    value = datetime.fromisoformat(text).astimezone(timezone.utc)
    if start and (match[1] or "")[6:] not in ("", "0"):
        value += timedelta(microseconds=1)
    return value.isoformat(timespec="microseconds").replace("+00:00", "Z")


def labels(slug: str, cache: Path, download: bool) -> str:
    """Project only the predeclared launch tasks, never the researcher's artifact verdicts."""
    scenario = slug.split("-")[0]
    source = acquire(reference(slug, "logger"), cache, download)
    output = StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(("action_id", "action", "host", "peer", "object", "utc", "end_utc"))
    pending = None
    count = 0
    planned = PLAN["westminster"].get(slug)
    completed = set()
    for _, row in _rows(source, {"Action", "Phase", "UTC", "Note"}):
        task = row["Action"]
        if planned:
            if task not in planned:
                continue
            if task in completed:
                raise ValueError("Repeated holdout task")
            image = planned[task]
        elif scenario == "s2":
            if not re.fullmatch(r"A0[1-6]", task):
                raise ValueError("Unknown launch task")
            image = BASELINE[int(task[1:]) - 1]
        elif task == {"s4": "A04", "s7": "A01"}[scenario]:
            image = APPS[scenario][0]
        else:
            continue
        if row["Phase"] == "start" and pending is None:
            pending = task, _bound(row["UTC"], True)
        elif row["Phase"] == "end" and pending and pending[0] == task:
            count += 1
            completed.add(task)
            writer.writerow((f"{slug}-{task}-{count:02}", "application_launch", HOST, "", image,
                             pending[1], _bound(row["UTC"], False)))
            pending = None
        else:
            raise ValueError("Logger phases are out of order")
    if pending or (completed != set(planned) if planned else count != (18 if scenario == "s2" else 1)):
        raise ValueError("Incomplete action diary")
    return output.getvalue()
