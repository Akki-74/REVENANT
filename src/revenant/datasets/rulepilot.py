"""Freeze de-identified Sysmon process starts before opening external annotations."""

from collections import defaultdict
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from evtx import PyEvtxParser

from .. import protocol
from ..pipeline import canonical, digest, fingerprint, now, reconstruct, write
from ..review import review


PLAN_SHA = "d6fefe5b3f2f4c204c4ea3a2804b4462d8543c5cd8e63fdad6fa9ef7554c6304"
PLAN = json.loads(protocol._check(Path(__file__).with_suffix(".json"), PLAN_SHA))
PREFIX = "Simulated-Atomic-Test-with-Ground-Truth/"
CHANNEL = "Microsoft-Windows-Sysmon/Operational"
PROVIDER = "Microsoft-Windows-Sysmon"
_PATH = re.compile(r"[a-z]:\\windows\\(?:system32|syswow64)\\([a-z0-9.]+)")
_STAMP = re.compile(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3}")
LIMITS = [
    "Process starts from a controlled Windows recording. Each host is pseudonymized.",
    "An image association suggests context only. It cannot prove an operation, outcome or intent.",
    "External reference labels apply to specific events. Unlabeled records have unknown status.",
]


def recordings():
    """Group membership is for matching only. No technique code is sent to the rule engine as input."""
    index = 0
    for group in PLAN["groups"]:
        stem = group.replace(".", "_")
        for suffix in (("", "_new") if group == "T1555" else ("",)):
            index += 1
            yield f"recording-{index:02}", group, f"{PREFIX}ttp_logs/{group}/{stem}{suffix}.evtx"


def archive(path=None):
    path = path or Path("cases/source-cache") / PLAN["sha256"]
    if not path.is_file():
        raise ValueError("Supply the published RulePilot log ZIP via --archive. See docs/rulepilot-protocol.md")
    with path.open("rb") as stream:
        data = stream.read(PLAN["archive_bytes"] + 1)
    if len(data) != PLAN["archive_bytes"] or sha256(data).hexdigest() != PLAN["sha256"]:
        raise ValueError("Unexpected RulePilot archive size or SHA-256")
    return ZipFile(BytesIO(data))


def member(bundle, name, limit):
    matches = [entry for entry in bundle.infolist() if entry.filename == name]
    if len(matches) != 1 or not 0 < matches[0].file_size <= limit:
        raise ValueError("Missing, repeated or oversized study member")
    return bundle.read(matches[0])


def mapping():
    return {"version": "mapping-1", "rules": [
        {"id": "system-image-" + image[:-4], "action": "process_start", "rule_version": "1.0",
         "object": image, "observations": [{"source": "windows", "kind": "process_start"}],
         "technique": technique, "rationale": LIMITS[1]}
        for image, technique in PLAN["associations"].items()]}


def identity(value):
    return sha256(value.casefold().encode("utf-8")).hexdigest()


def project(event):
    system = event["System"]
    if (system.get("Channel") != CHANNEL or system.get("EventID") != 1
            or system.get("Provider", {}).get("#attributes", {}).get("Name") != PROVIDER):
        return None
    fields = event["EventData"]
    stamp = fields["UtcTime"]
    number, pid = int(system["EventRecordID"]), int(fields["ProcessId"])
    if not _STAMP.fullmatch(stamp) or number <= 0 or pid < 0 or not system["Computer"]:
        raise ValueError("Invalid record identity or timestamp")
    image = fields["Image"].casefold()
    original = (fields.get("OriginalFileName") or "").casefold()
    path = _PATH.fullmatch(image)
    candidate = path[1] if path else None
    if candidate not in PLAN["associations"] or original not in ("", "-", candidate):
        candidate = "application-" + identity(image)[:20]
    details = {"input_key": "sysmon", "source_locator": f"Sysmon#record={number}",
               "provider": PROVIDER, "channel": CHANNEL, "event_id": 1, "record_id": number,
               "pid": pid, "image_key": identity(image), "host_key": identity(system["Computer"])}
    if fields.get("ProcessGuid"):
        details["process_key"] = identity(fields["ProcessGuid"].strip("{}"))
    return {"source": "windows", "host": "HOST-" + details["host_key"][:16], "kind": "process_start",
            "object": candidate, "timestamp": stamp.replace(" ", "T") + "Z", "details": details}


def _freeze(folder, slug, blob):
    grouped = defaultdict(list)
    parser = PyEvtxParser(BytesIO(blob))
    scanned = 0
    for record in parser.records_json():
        scanned += 1
        observation = project(json.loads(record["data"])["Event"])
        if observation:
            host = observation.pop("host")
            observation.pop("source")
            grouped[host].append(observation)
    if not scanned:
        raise ValueError("Empty recording")
    if not grouped:
        grouped["HOST-UNKNOWN"] = []
    directory = folder / "evidence"
    directory.mkdir(parents=True)
    evidence = []
    for i, (host, rows) in enumerate(sorted(grouped.items()), 1):
        path = directory / f"processes-{i}.jsonl"
        write(path, "".join(canonical(row) + "\n" for row in rows))
        evidence.append({"evidence_id": f"SYS-{i}", "host": host, "source": "windows", "path": path.name,
                         "sha256": digest(path), "size_bytes": path.stat().st_size, "format": "jsonl",
                         "collector": "Public Sysmon projection", "collected_at": now()})
    source = {"url": PLAN["source"], "title": "RulePilot Windows logs", "sha256": sha256(blob).hexdigest(),
              "description": "EVTX member digest from the pinned archive · " + slug}
    manifest = directory / "manifest.json"
    write(manifest, canonical({"case_id": slug.upper(), "kind": "public", "title": "Windows · " + slug,
                               "limitations": LIMITS, "evidence": evidence, "provenance": [source]}) + "\n")
    run = folder / "run"
    meta = reconstruct(manifest, run, launch_rule="intent-1", mapping=mapping())
    if meta["event_count"] != sum(map(len, grouped.values())) or any(e["rejected"] for e in meta["evidence"]):
        raise ValueError("Incomplete process projection")
    audit = review(run, folder / "review.md")
    if audit["citations"] != meta["event_count"]:
        raise ValueError("Process projection is missing citations")
    return {"scanned": scanned, "observations": meta["event_count"], "findings": audit["findings"],
            "source_sha256": source["sha256"], "timeline_sha256": meta["outputs"]["timeline.csv"],
            "findings_sha256": meta["outputs"]["findings.json"]}


def freeze(out: Path, path=None):
    if out.exists() or out.is_symlink():
        raise ValueError("Choose a fresh output directory")
    out.parent.mkdir(parents=True, exist_ok=True)
    with archive(path) as bundle, TemporaryDirectory(dir=out.parent, prefix=".freeze-") as stage:
        root = Path(stage) / "study"
        cases = {}
        for slug, _, name in recordings():
            data = member(bundle, name, 70 * 1024**2)
            cases[slug] = _freeze(root / slug, slug, data)
        report = {"protocol_sha256": PLAN_SHA, "mapping_sha256": fingerprint(mapping()), "cases": cases}
        write(root / "frozen.json", canonical(report) + "\n")
        root.rename(out)
    return report
