"""Link an external positive label to a cited frozen record, without time-window matching."""

from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from . import rulepilot as rp
from ..pipeline import canonical, fingerprint, read, verify, write
from ..review import review
from ..store import csv_text, query


# Fingerprint of validation/v1/rulepilot-frozen.json in commit 22698f2.
FROZEN = "f2cb948d1080dcb1a150836edd1df963c8a35117e525425bcbcbd080d755bfe6"
_FIELDS = re.compile(r"^(LogName|SourceName|EventCode|ComputerName|RecordNumber|ProcessId|"
                     r"ProcessGuid|UtcTime|Image)[=:]([^\n]*)$", re.M)
_STATES = ("exact", "different", "abstained", "missing", "conflict", "ambiguous", "non_process")


def references(blob):
    """Parse only named identity fields. Never store or render the supplied free text."""
    text = blob.decode("utf-8-sig")
    chunks = re.split(r"(?m)(?=^LogName=)", text)[1:]
    if not chunks or len(chunks) != len(re.findall(r"^RecordNumber=", text, re.M)):
        raise ValueError("Incomplete reference record boundaries")
    for n, chunk in enumerate(chunks, 1):
        fields = _FIELDS.findall(chunk)
        row = {k: v.strip() for k, v in fields}
        base = ("LogName", "SourceName", "EventCode", "ComputerName", "RecordNumber")
        if (len(row) != len(fields) or not all(row.get(k) for k in base)
                or not row["RecordNumber"].isdecimal() or int(row["RecordNumber"]) <= 0
                or not row["EventCode"].isdecimal()):
            raise ValueError(f"Invalid reference identity in entry {n}")
        record = int(row["RecordNumber"])
        event = int(row["EventCode"])
        host = rp.identity(row["ComputerName"])
        ref = {"host": host, "record": record, "channel": row["LogName"], "provider": row["SourceName"],
               "event": event, "position": n}
        if event == 1 and row["LogName"] == rp.CHANNEL and row["SourceName"] == rp.PROVIDER:
            if (not rp._STAMP.fullmatch(row.get("UtcTime", "")) or not row.get("ProcessId", "").isdecimal()
                    or not row.get("Image") or not row.get("ProcessGuid", "").strip("{}")):
                raise ValueError(f"Incomplete process identity in entry {n}")
            ref.update(time=row["UtcTime"].replace(" ", "T") + "Z", pid=int(row["ProcessId"]),
                       process=rp.identity(row["ProcessGuid"].strip("{}")), image=rp.identity(row["Image"]))
        yield ref


def _observations(root, slug, expected):
    path = root / slug / "run"
    if not path.resolve().is_relative_to(root.resolve()):
        raise ValueError("Recording outside the selected study")
    meta = verify(path)
    if (meta["case_id"] != slug.upper() or meta["omitted"] or meta["kind"] != "public"
            or meta["config"].get("mapping") != rp.mapping()
            or meta["outputs"]["timeline.csv"] != expected["timeline_sha256"]
            or meta["outputs"]["findings.json"] != expected["findings_sha256"]
            or [r["sha256"] for r in meta["provenance"]] != [expected["source_sha256"]]):
        raise ValueError("Run differs from the published freeze")
    observations = query(path)["items"]
    if (len(observations) != expected["observations"]
            or sha256(csv_text(observations).encode()).hexdigest() != expected["timeline_sha256"]):
        raise ValueError("Database observations disagree with the frozen timeline")
    findings = read(path / "findings.json")
    cited = {}
    for finding in findings:
        if not finding["event_ids"] or finding["action"] != "process_start":
            raise ValueError("Unexpected process finding")
        for key in finding["event_ids"]:
            if key in cited:
                raise ValueError("Repeated process attribution")
            cited[key] = finding
    if len(findings) != expected["findings"] or set(cited) != {e["event_id"] for e in observations}:
        raise ValueError("Process citations do not cover the frozen records")
    for event in observations:
        fields = event["details"]
        finding = cited[event["event_id"]]
        if (event["source"] != "windows" or event["kind"] != "process_start"
                or (fields["channel"], fields["provider"], fields["event_id"]) != (rp.CHANNEL, rp.PROVIDER, 1)
                or any(finding[k] != event[k] for k in ("utc", "host", "object"))):
            raise ValueError("Inconsistent process citation")
        yield {"record": fields["record_id"], "host": fields["host_key"], "pid": fields["pid"],
               "process": fields.get("process_key"), "image": fields["image_key"], "time": event["raw_time"],
               "slug": slug, "finding": finding["finding_id"], "event_id": event["event_id"],
               "technique": finding.get("technique") if not finding["conflicts"]
               and finding["assessment"] in ("single-source", "corroborated") else None}


def compare(group, observations, labels):
    """One vote per unique group and reference. Retain the original source positions for audit."""
    index, references_by_id = defaultdict(list), {}
    predictions = set()
    for obs in observations:
        index[obs["record"]].append(obs)
        if obs["technique"]:
            predictions.add((obs["slug"], obs["finding"]))
    for label in labels:
        key = (label["channel"], label["host"], label["record"])
        data = {k: v for k, v in label.items() if k != "position"}
        previous, entries = references_by_id.setdefault(key, (data, []))
        if previous != data:
            raise ValueError("Conflicting annotations on one external record")
        entries.append(label["position"])

    audit, linked = [], set()
    for label, entries in references_by_id.values():
        row = {"reference": group, "positions": entries, "status": "non_process"}
        if "process" in label:
            options = index[label["record"]]
            exact = [o for o in options if all(o[k] == label[k] for k in ("time", "host", "pid", "process", "image"))]
            if not exact:
                row["status"] = "conflict" if options else "missing"
            elif len(exact) > 1:
                row["status"] = "ambiguous"
            else:
                item = exact[0]
                prediction = item["technique"]
                row.update({k: item[k] for k in ("slug", "finding", "event_id", "technique")})
                row["status"] = "exact" if prediction == group else "different" if prediction else "abstained"
                linked.add((item["slug"], item["finding"]))
        audit.append(row)
    counts = Counter(r["status"] for r in audit)
    raw = sum(len(r["positions"]) for r in audit)
    summary = {"raw": raw, "duplicates": raw - len(audit), "unique": len(audit),
               "process_labels": len(audit) - counts["non_process"], **{k: counts[k] for k in _STATES},
               "predictions": len(predictions), "unlinked_predictions": len(predictions - linked)}
    return summary, audit


def _coverage(groups, supported):
    return {"total": len(groups), "supported": sorted(groups & supported),
            "unsupported": sorted(groups - supported),
            "coverage": len(groups & supported) / len(groups) if groups else None}


def _matrix(root, folder, report, audit):
    """Produce portable links to reviewed findings without copying source logs or answer text."""
    labels = {"different": "Different technique", "exact": "Agreement", "abstained": "No assignment",
              "non_process": "Outside process scope", "ambiguous": "Ambiguous", "missing": "Missing",
              "conflict": "Identity conflict"}
    totals = report["totals"]
    linked = sum(totals[k] for k in ("exact", "different", "abstained"))
    lines = ["# External Windows technique comparison", "",
             f"{linked} of {totals['process_labels']} process labels link to a unique record. "
             f"{totals['exact']} agree, {totals['different']} differ and {totals['abstained']} "
             "have no candidate assignment.", "",
             f"{totals['duplicates']} repeated entries count once. {totals['non_process']} other "
             f"records are outside process scope. {totals['unlinked_predictions']} predictions "
             "lack a linked positive reference. Their correctness is unknown.", ""]
    for scope, name in (("all", "All reference techniques"), ("planned", "Predeclared techniques")):
        metrics = report[scope]
        lines += [f"**{name}** · {len(metrics['supported'])}/{metrics['total']} with at least one agreement", "",
                  "Without agreement · " + (", ".join(metrics["unsupported"]) or "None"), ""]
    lines += [*report["limits"], "", "## Evidence by external reference", "",
              "Positions count records from one in each technique's answer file. Each link opens "
              "the cited finding and its original Sysmon record number. The individual reviews "
              "have no separate action diary, so they contain no timing score.", "",
              "| Reference | Positions | Result | Candidate | Recording and finding |", "|---|---|---|---|---|"]
    reviewed = set()
    for row in audit:
        target = "—"
        if "finding" in row:
            slug, key = row["slug"], row["finding"]
            if slug not in reviewed:
                review(root / slug / "run", folder / f"{slug}.md")
                reviewed.add(slug)
            target = f"[{slug} · {key}]({slug}.md#{key})"
        positions = ", ".join(map(str, row["positions"]))
        lines.append(f"| {row['reference']} | {positions} | {labels[row['status']]} | "
                     f"{row.get('technique') or '—'} | {target} |")
    write(folder / "matrix.md", "\n".join(lines) + "\n")


def evaluate(root: Path, out: Path, path=None):
    if out.exists() or out.is_symlink() or out.resolve().is_relative_to(root.resolve()):
        raise ValueError("Choose a fresh report directory outside the frozen study")
    frozen = read(root / "frozen.json")
    if (fingerprint(frozen) != FROZEN or frozen["mapping_sha256"] != fingerprint(rp.mapping())
            or frozen["protocol_sha256"] != rp.PLAN_SHA):
        raise ValueError("Study does not match the pre-scoring freeze")
    groups = defaultdict(list)
    for slug, group, _ in rp.recordings():
        groups[group].extend(_observations(root, slug, frozen["cases"][slug]))

    summaries, audit, hashes = {}, [], {}
    with rp.archive(path) as bundle:
        for group, observations in groups.items():
            name = (rp.PREFIX + "TTP_malicious_logs(Ground-Truth)/" +
                    group.replace(".", "_") + "_malicious_logs(GT).txt")
            blob = rp.member(bundle, name, 256 * 1024)
            hashes[group] = sha256(blob).hexdigest()
            summaries[group], rows = compare(group, observations, references(blob))
            audit.extend(rows)
    totals = Counter()
    for summary in summaries.values():
        totals.update(summary)
    supported = {k for k, v in summaries.items() if v["exact"]}
    report = {"frozen_sha256": FROZEN, "labels_sha256": hashes, "groups": summaries,
              "totals": dict(totals), "all": _coverage(set(groups), supported),
              "planned": _coverage(set(rp.PLAN["associations"].values()), supported),
              "limits": rp.LIMITS, "audit_sha256": fingerprint(audit)}
    out.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=out.parent, prefix=".external-") as stage:
        folder = Path(stage) / "report"
        folder.mkdir()
        _matrix(root, folder, report, audit)
        write(folder / "results.json", canonical(report) + "\n")
        write(folder / "links.json", canonical(audit) + "\n")
        folder.rename(out)
    return report
