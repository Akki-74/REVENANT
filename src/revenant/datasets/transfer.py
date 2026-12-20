"""Unscored Windows 11 transfer check on Studiawan et al., Zenodo 15493424."""

import csv
from hashlib import sha256
from pathlib import Path, PureWindowsPath
import re
import tempfile
from urllib.request import Request, urlopen
import zlib

from ..pipeline import canonical, digest, now, read, reconstruct, verify, write


# Only the raw DEFLATE stream for scenario-1/timeline/full/timeline.csv.
# The member's ZIP local header starts at 593073269 and occupies 99 bytes.
URL = "https://zenodo.org/api/records/15493424/files/scenario-1.zip/content"
FIRST, LENGTH, ARCHIVE = 593073368, 35702678, 629486393
PIN = "dab0ed8d76b7c4b5bf3d68a0358ae027e938ad0f10d547a387374acaa5c9564c"
CSV_BYTES, CSV_ROWS = 771868105, 2233799
CSV_SHA256 = "71a4657f4a7b4d98241f62d8af2ecd110b357ef34b0657cf162d0b08fccea876"
HEADER = ["datetime", "timestamp_desc", "source", "source_long", "message", "parser", "display_name", "tag"]
APPS = {"msedge.exe", "cmd.exe", "explorer.exe", "firefox installer.exe", "firefox.exe"}
TITLE = "Windows 11 · Plaso transfer assessment"
LIMITS = [
    "Unscored. The study's event summaries derive from this timeline. Independent intent accuracy is unmeasured.",
    "The full timeline includes activity outside the scripted session. No action windows were used.",
    "Only Security 4688 creation times and Prefetch execution times for five programs are in scope.",
    "An execution trace alone cannot establish a deliberate user launch.",
]


def _acquire(cache: Path, download: bool) -> bytes:
    """Verify the exact compressed range before allowing a single inflate operation."""
    path = cache / PIN
    missing = not path.is_file()
    if missing:
        if not download:
            raise ValueError("Missing Plaso transfer source. Use --download to populate the cache.")
        bounds = f"{FIRST}-{FIRST + LENGTH - 1}"
        request = Request(URL, headers={"Range": f"bytes={bounds}", "Accept-Encoding": "identity"})
        with urlopen(request, timeout=90) as response:
            if (response.status != 206 or response.geturl() != URL
                    or response.headers.get("Content-Range") != f"bytes {bounds}/{ARCHIVE}"):
                raise ValueError("Expected only the registered HTTPS timeline range")
            blob = response.read(LENGTH + 1)
    else:
        with path.open("rb") as source:
            blob = source.read(LENGTH + 1)
    if len(blob) != LENGTH or sha256(blob).hexdigest() != PIN:
        raise ValueError("Transfer source size or SHA-256 mismatch")
    if missing:
        cache.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as output:
            output.write(blob)
    return blob


def _lines(blob):
    """Bound each inflate operation, check EOF and hash the full unfiltered CSV."""
    decoder = zlib.decompressobj(-zlib.MAX_WBITS)
    checksum = sha256()
    size, pending = 0, b""
    for offset in range(0, len(blob), 65536):
        block = blob[offset:offset + 65536]
        while block:
            chunk = decoder.decompress(block, min(1048576, CSV_BYTES - size + 1))
            size += len(chunk)
            if size > CSV_BYTES or decoder.unused_data:
                raise ValueError("Excess timeline data")
            block = decoder.unconsumed_tail
            checksum.update(chunk)
            lines = (pending + chunk).split(b"\n")
            pending = lines.pop()
            if len(pending) > 4 * 1024 * 1024:
                raise ValueError("Oversized timeline line")
            for line in lines:
                yield line.decode("utf-8") + "\n"
    if not decoder.eof or size != CSV_BYTES or checksum.hexdigest() != CSV_SHA256:
        raise ValueError("Incomplete timeline or CSV SHA-256 mismatch")
    if pending:
        yield pending.decode("utf-8")


def _select(row, line):
    stamp, meaning, source, family, message, parser, _, _ = row
    details = {"input_key": "plaso", "source_locator": f"line:{line}"}
    if ((source, family, parser) == ("LOG", "WinPrefetch", "prefetch")
            and meaning in {"Last Time Executed", "Previous Last Time Executed"}):
        match = re.match(r"Prefetch \[([^\]]+)\] was executed\b", message)
        if not match or match[1].casefold() not in APPS:
            return None
        return "disk", {"kind": "prefetch_run", "object": match[1].casefold(), "timestamp": stamp,
                        "time_meaning": "Prefetch · " + meaning, "details": details}
    if ((source, family, parser, meaning) != ("EVT", "WinEVTX", "winevtx", "Creation Time")
            or not message.startswith("[4688 / 0x1250]")
            or "Source Name: Microsoft-Windows-Security-Auditing Strings:" not in message):
        return None
    # This Plaso release prints 15 unnamed Windows 4688 fields. Never search
    # across argument text or copy free-form values into the derived case.
    fields = re.findall(r"'([^']*)'", message.partition("Strings:")[2].partition("Computer Name:")[0])
    record = re.search(r"Record Number: (\d+)", message)
    if len(fields) != 15 or not record:
        raise ValueError(f"Unexpected Security fields on timeline line {line}")
    image = PureWindowsPath(fields[5]).name.casefold()
    if image not in APPS:
        return None
    parent = PureWindowsPath(fields[13]).name.casefold()
    if parent in ("explorer.exe", "sihost.exe"):
        kind = "shell_launch"
    elif parent == image:
        kind = "child_start"
    else:
        kind, parent = "other_start", "other"
    details.update(event_id=4688, record_id=int(record[1]), parent=parent)
    return "windows", {"kind": kind, "object": image, "timestamp": stamp,
                       "time_meaning": "Security process creation logged", "details": details}


def _project(blob):
    groups = {"windows": [], "disk": []}
    previous = csv.field_size_limit(4 * 1024 * 1024)
    try:
        reader = csv.reader(_lines(blob), strict=True)
        if next(reader, None) != HEADER:
            raise ValueError("Unexpected Plaso timeline header")
        count = 0
        for count, row in enumerate(reader, 1):
            if len(row) != len(HEADER):
                raise ValueError(f"Bad Plaso row ending on line {reader.line_num}")
            selected = _select(row, reader.line_num)
            if selected:
                source, event = selected
                groups[source].append(event)
    except (csv.Error, zlib.error, UnicodeError) as error:
        raise ValueError("Invalid Plaso timeline") from error
    finally:
        csv.field_size_limit(previous)
    if count != CSV_ROWS or not any(groups.values()):
        raise ValueError("Incomplete timeline or no in-scope observations")
    return groups


def build(out: Path, cache: Path, download: bool = False) -> dict:
    out = out.resolve()
    if out.exists() or cache.resolve().is_relative_to(out):
        raise ValueError("Use a fresh transfer directory separate from the cache")
    groups = _project(_acquire(cache, download))
    counts = {source: len(rows) for source, rows in groups.items()}
    total = sum(counts.values())
    reference = {
        "title": "Studiawan et al. · Windows 11 · Scenario 1", "url": URL, "sha256": PIN,
        "description": (f"Full Plaso timeline. SHA-256 covers compressed bytes {FIRST}–{FIRST + LENGTH - 1}. "
                        f"Uncompressed CSV SHA-256 {CSV_SHA256}. Scanned {CSV_ROWS} rows, selected {total}."),
    }
    limits = LIMITS.copy()
    for source, name in (("windows", "Security 4688"), ("disk", "Prefetch")):
        if not counts[source]:
            limits.append(f"No in-scope {name} observations were available in the export.")
    manifest = {"case_id": "PUBLIC-PLASO-01", "kind": "public", "title": TITLE,
                "provenance": [reference], "limitations": limits, "evidence": []}
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".transfer-", dir=out.parent) as temp:
        root = Path(temp) / "transfer"
        folder = root / "evidence"
        folder.mkdir(parents=True)
        for source, rows in groups.items():
            if not rows:
                continue
            path = folder / (source + ".jsonl")
            write(path, "".join(canonical(row) + "\n" for row in rows))
            manifest["evidence"].append({
                "source": source, "host": "WIN11-VM", "evidence_id": source.upper() + "-01",
                "path": path.name, "format": "jsonl", "size_bytes": path.stat().st_size,
                "sha256": digest(path), "collected_at": now(), "collector": reference["title"],
            })
        case = folder / "manifest.json"
        write(case, canonical(manifest) + "\n")
        run = root / "run"
        meta = reconstruct(case, run, launch_rule="intent-1")
        if verify(run) != meta or meta["event_count"] != total:
            raise ValueError("Transfer reconstruction did not preserve all selected observations")
        findings = read(run / "findings.json")
        summary = {
            "evaluated": False, "rows": CSV_ROWS, "selected": counts, "skipped": CSV_ROWS - total,
            "events": total, "findings": len(findings),
            "unresolved": sum(f["assessment"] == "unresolved" for f in findings),
            "timeline_sha256": meta["outputs"]["timeline.csv"],
            "findings_sha256": meta["outputs"]["findings.json"],
        }
        write(root / "transfer.json", canonical(summary) + "\n")
        root.rename(out)
    return summary
