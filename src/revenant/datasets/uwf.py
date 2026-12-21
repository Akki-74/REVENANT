"""UWF-ZeekData24 network-only abstention control, with embedded labels held back."""

from collections import Counter, defaultdict
import csv
from datetime import datetime, timezone
from decimal import Decimal
from io import StringIO
from ipaddress import ip_address
from itertools import combinations
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from . import acquire
from ..pipeline import canonical, digest, fingerprint, now, read, reconstruct, write
from ..review import review


BASE = "https://datasets.uwf.edu/data/UWF-ZeekData24/csv/"
PINS = {
    "p1": ("Exfiltration/part-00000-6a530c25-0f6b-46a1-ba16-c6b658ef75e8-c000.csv",
           "b485153727b8a630582838eebf75c924cb0b49476b69de1b728b85d4371827f0"),
    "p2": ("Defense_Evasion/part-00000-de4985c7-284a-4b6e-b507-e69a2d172582-c000.csv",
           "801594d09ce3b9a18f86199a4dbff04511e375910f3d0d932a6dcde1153cb101"),
    "p3": ("Initial_Access/part-00000-9a37b839-429e-444b-82a5-a6d5e69dad7e-c000.csv",
           "faf6b9e07a7dab23ce364898772af062f51ddef4feb9329778750f8ed699d0e6"),
}
LIMITS = [
    "The authors supplied technique labels in the same CSV as the flows. Timing is not independently measured.",
    "The projection retains only endpoint aliases, flow references, observation times and source locations.",
    "A flow identifies network contact. It cannot confirm a completed file save or establish a technique.",
    "Some flows appear in several partitions. Partition counts describe overlapping populations.",
    "Duplicate and unrecognized annotations are unscored. Positive references count distinct UID and technique pairs.",
    "No technique mapping is enabled. This control measures abstention on network-only inputs.",
]


def _rows(blob, fields, *, compare_telemetry=False):
    """Select named fields by position, leaving the other columns unused."""
    try:
        reader = csv.reader(StringIO(blob.decode("utf-8-sig"), newline=""), strict=True)
        header = next(reader, [])
        if len(header) != len(set(header)) or not all(header) or not set(fields).issubset(header):
            raise ValueError("Unexpected UWF CSV header")
        indexes = [header.index(field) for field in fields]
        for row in reader:
            if len(row) != len(header):
                raise ValueError(f"Malformed UWF row ending at line {reader.line_num}")
            # Ephemeral comparison only. Do not export a host or network identity digest.
            signature = None
            if compare_telemetry:
                signature = fingerprint({k: v for k, v in zip(header, row) if not k.startswith("label_")})
            yield reader.line_num, [row[index] for index in indexes], signature
    except (UnicodeError, csv.Error) as exc:
        raise ValueError("Unreadable UWF CSV") from exc


def _uid(value):
    if not re.fullmatch("[A-Za-z0-9]{1,64}", value):
        raise ValueError("Invalid UWF flow UID")
    return fingerprint(["UWF-ZeekData24", value])


def _timestamp(value):
    # Spark emits Zeek's epoch seconds in scientific notation. Never round through binary float.
    if not re.fullmatch(r"(?:[0-9]{10}(?:\.[0-9]{1,6})?|[0-9]\.[0-9]{9,15}[Ee]\+?9)", value):
        raise ValueError("Unexpected UWF epoch timestamp")
    seconds, _, fraction = format(Decimal(value), "f").partition(".")
    instant = datetime.fromtimestamp(int(seconds), tz=timezone.utc)
    return instant.strftime("%Y-%m-%dT%H:%M:%S") + ("." + fraction if fraction else "") + "Z"


def project(blob):
    """Replace addresses with recording-local aliases. Retain each observation, including repeated UIDs."""
    aliases, groups = {}, defaultdict(list)

    def alias(value):
        try:
            address = ip_address(value)
        except ValueError:
            raise ValueError("Expected a valid UWF endpoint address") from None
        return aliases.setdefault(address, f"ENDPOINT-{len(aliases)+1:03}")

    for line, (uid, ts, src, dst), _ in _rows(blob, ("uid", "ts", "src_ip_zeek", "dest_ip_zeek")):
        host, peer = alias(src), alias(dst)
        if host == peer:
            raise ValueError("UWF network control requires distinct endpoints")
        groups[host].append({
            "kind": "connection", "object": _uid(uid), "timestamp": _timestamp(ts), "time_meaning": "flow_start",
            "details": {"peer": peer, "input_key": "flows", "source_locator": f"line:{line}"},
        })
    if not groups:
        raise ValueError("Empty UWF projection")
    return groups


def _freeze(folder, slug, blob):
    directory = folder / "evidence"
    directory.mkdir(parents=True)
    title = f"UWF-ZeekData24 · {slug}"
    # The public download path includes a category name. Only use the parent URL in the case.
    ref = {"title": title, "description": "Zeek network flow partition", "url": BASE, "sha256": PINS[slug][1]}
    manifest = {"case_id": "PUBLIC-UWF-" + slug.upper(), "title": title, "kind": "public",
                "provenance": [ref], "limitations": LIMITS, "evidence": []}
    count = 0
    for index, (host, rows) in enumerate(project(blob).items(), 1):
        file = directory / f"flows-{index}.jsonl"
        write(file, "".join(canonical(row) + "\n" for row in rows))
        manifest["evidence"].append({
            "host": host, "source": "network", "evidence_id": f"NET-{index}", "format": "jsonl",
            "path": file.name, "size_bytes": file.stat().st_size, "sha256": digest(file),
            "collector": "UWF public data import", "collected_at": now(),
        })
        count += len(rows)
    case = directory / "manifest.json"
    write(case, canonical(manifest) + "\n")
    meta = reconstruct(case, folder / "run", launch_rule="intent-1")
    if meta["event_count"] != count or any(item["rejected"] for item in meta["evidence"]):
        raise ValueError("Incomplete UWF projection")
    return meta


def labels(blob):
    """Read embedded reference codes only after every reconstruction has been published to staging."""
    for line, (uid, label), signature in _rows(blob, ("uid", "label_technique"), compare_telemetry=True):
        technique = label if re.fullmatch(r"T[0-9]{4}(?:\.[0-9]{3})?", label) else None
        status = "positive" if technique else "duplicate" if label == "Duplicate" else "unrecognized"
        yield _uid(uid), signature, {"source_locator": f"line:{line}", "status": status, "technique": technique}


def _connections(run):
    """Index only exact, cited contact findings. Unresolved file claims provide no technique evidence."""
    with (run / "timeline.csv").open(encoding="utf-8", newline="") as file:
        events = {event["event_id"]: event["object"] for event in csv.DictReader(file)}
    links = defaultdict(list)
    for f in read(run / "findings.json"):
        if f["action"] != "connection" or f["assessment"] == "unresolved" or f["conflicts"]:
            continue
        for key in f["event_ids"]:
            if events[key] != f["object"]:
                raise ValueError("UWF flow and citation disagree")
            links[f["object"]].append((key, f))
    if Counter(events.keys()) != Counter(key for items in links.values() for key, _ in items):
        raise ValueError("Incomplete UWF connection citations")
    return links


def _compare(root, blobs, meta):
    partitions, members = {}, {}
    identities, predictions = defaultdict(set), defaultdict(set)
    references = defaultdict(set)
    ambiguous = set()
    for slug, blob in blobs.items():
        folder = root / slug
        audit = review(folder / "run", folder / "review.md")
        links = _connections(folder / "run")
        members[slug] = set(links)
        rows = []
        for uid, signature, ref in labels(blob):
            identities[uid].add(signature)
            if len(links[uid]) != 1:
                ambiguous.add(uid)
            else:
                event_id, finding = links[uid][0]
                ref.update(event_id=event_id, finding_id=finding["finding_id"])
                predictions[uid].add(finding.get("technique"))
            if ref["technique"]:
                references[uid].add(ref["technique"])
            rows.append(ref)
        path = folder / "references.jsonl"
        write(path, "".join(canonical(row) + "\n" for row in rows))
        counts = Counter(ref["status"] for ref in rows)
        outputs = meta[slug]["outputs"]
        partitions[slug] = {
            "rows": len(rows), "unique_uids": len(members[slug]), "positive_rows": counts["positive"],
            "duplicate_rows": counts["duplicate"], "unrecognized_rows": counts["unrecognized"], "audit": audit,
            "source_sha256": PINS[slug][1], "timeline_sha256": outputs["timeline.csv"],
            "findings_sha256": outputs["findings.json"], "references_sha256": digest(path),
        }

    ambiguous.update(uid for uid, signatures in identities.items() if len(signatures) != 1)
    ambiguous.update(uid for uid, claims in predictions.items() if len(claims) != 1)
    pairs = {(uid, code) for uid, codes in references.items() for code in codes}
    techniques = {}
    for uid, code in pairs:
        stats = techniques.setdefault(code, {"references": 0, "confirmed": 0, "ambiguous": 0, "abstained": 0})
        stats["references"] += 1
        if uid in ambiguous:
            stats["ambiguous"] += 1
        elif predictions[uid] == {code}:
            stats["confirmed"] += 1
        elif predictions[uid] == {None}:
            stats["abstained"] += 1
        else:
            raise ValueError("Unexpected technique assignment in the network-only control")
    overlap = Counter(uid for group in members.values() for uid in group)
    overall = {key: sum(row[key] for row in partitions.values())
               for key in ("rows", "positive_rows", "duplicate_rows", "unrecognized_rows")}
    overall.update(
        unique_uids=len(overlap), overlap_uids=sum(n > 1 for n in overlap.values()),
        ambiguous_uids=len(ambiguous), multi_label_uids=sum(len(codes) > 1 for codes in references.values()),
        positive_uids=len(references), positive_pairs=len(pairs), techniques=techniques,
        technique_coverage=sum(row["confirmed"] > 0 for row in techniques.values()) / len(techniques)
        if techniques else None,
    )
    for status in ("confirmed", "abstained", "ambiguous"):
        overall[status + "_pairs"] = sum(row[status] for row in techniques.values())
    return {"study": "UWF-ZeekData24", "partitions": partitions, "overall": overall, "limitations": LIMITS,
            "pairwise_overlap": {f"{a}-{b}": len(members[a] & members[b]) for a, b in combinations(members, 2)}}


def build(out: Path, cache: Path, download=False):
    """Preserve the three frozen runs separately, then compare joined labels by UID."""
    if out.exists() or out.is_symlink():
        raise ValueError("Choose a new UWF comparison folder")
    out.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=out.parent, prefix=".uwf-") as stage:
        root = Path(stage) / "partitions"
        blobs = {slug: acquire({"url": BASE + path, "title": "UWF-ZeekData24 " + slug, "sha256": checksum},
                               cache, download) for slug, (path, checksum) in PINS.items()}
        meta = {slug: _freeze(root / slug, slug, blob) for slug, blob in blobs.items()}
        report = _compare(root, blobs, meta)
        write(root / "results.json", canonical(report) + "\n")
        root.rename(out)
    return report
