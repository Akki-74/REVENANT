"""Independent, post-reconstruction evaluation. Labels never enter the case loader."""

import csv
from collections import defaultdict
from datetime import datetime, timezone
from io import StringIO
from pathlib import Path
import hashlib
import re

from .pipeline import fingerprint, now, read, verify, write
from .store import canonical

IDENTITY = ("action", "host", "peer", "object")
PRECISE = {"second", "millisecond", "microsecond", "nanosecond"}
TOLERANCE = 2


def _stamp(row):
    utc = datetime.fromisoformat(row["utc"])
    if utc.tzinfo is None:
        raise ValueError("Reference time requires a UTC offset")
    return utc.astimezone(timezone.utc).replace(microsecond=0)


def _key(row):
    return tuple(row[field] for field in IDENTITY)


def parse_truth(raw: bytes) -> list[dict]:
    reader = csv.DictReader(StringIO(raw.decode("utf-8-sig")), strict=True)
    required = {*IDENTITY, "action_id", "utc"}
    fields = reader.fieldnames or []
    if len(fields) != len(set(fields)) or any(not name.strip() for name in fields):
        raise ValueError("Answer key headers must be unique and nonempty")
    if not required.issubset(fields):
        raise ValueError("Answer key requires " + ", ".join(sorted(required)))
    rows, ids = [], set()
    for row in reader:
        if None in row or None in row.values() or any(not row[k].strip() for k in required - {"peer"}):
            raise ValueError(f"Invalid answer key row {reader.line_num}")
        if row["action_id"] in ids:
            raise ValueError(f"Duplicate reference {row['action_id']}")
        if not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)", row["utc"]):
            raise ValueError("Reference timestamps require seconds and a UTC offset")
        _stamp(row)
        ids.add(row["action_id"])
        rows.append(row)
    return rows


def evaluate(findings, truth):
    """Prioritize exact UTC seconds, then maximize remaining chronological matches per identity."""
    actual = {a["action_id"]: a for a in truth}
    predicted = {f["finding_id"]: f for f in findings if f["assessment"] != "unresolved"}
    unresolved = sorted(f["finding_id"] for f in findings if f["assessment"] == "unresolved")
    by_action = defaultdict(list)
    by_prediction = defaultdict(list)
    for aid, a in actual.items():
        by_action[_key(a)].append((_stamp(a), aid))
    for fid, f in predicted.items():
        if f["utc"] and f["precision"] in PRECISE:
            by_prediction[_key(f)].append((_stamp(f), fid))

    matches, used, recovered = [], set(), set()
    ties = []
    for key, anchors in sorted(by_action.items()):
        targets = sorted(anchors)
        candidates = sorted(by_prediction[key])
        # Keep the deterministic tie break visible in the published scores.
        for group, field in ((targets, "action_ids"), (candidates, "finding_ids")):
            ids_by_second = defaultdict(list)
            for second, identifier in group:
                ids_by_second[second].append(identifier)
            for second, identifiers in ids_by_second.items():
                if len(identifiers) > 1:
                    ties.append({"second": second.isoformat(), field: identifiers})
        for tolerance in (0, TOLERANCE):
            i = j = 0
            while i < len(targets) and j < len(candidates):
                stamp, aid = targets[i]
                when, fid = candidates[j]
                difference = int((when - stamp).total_seconds())
                if aid in recovered:
                    i += 1
                elif fid in used:
                    j += 1
                elif difference < -tolerance:
                    j += 1
                elif difference > tolerance:
                    i += 1
                else:
                    matches.append({"action_id": aid, "finding_id": fid, "delta_seconds": difference})
                    used.add(fid)
                    recovered.add(aid)
                    i += 1
                    j += 1

    techniques = {a["technique"] for a in truth if a.get("technique")}
    supported = set()
    for match in matches:
        ref = actual[match["action_id"]]
        finding = predicted[match["finding_id"]]
        if ref.get("technique") and ref["technique"] == finding.get("technique") and finding["event_ids"]:
            supported.add(ref["technique"])
    exact = sum(m["delta_seconds"] == 0 for m in matches)
    return {
        "total": len(truth), "matched": len(matches), "same_second": exact,
        "recovery": exact / len(truth) if truth else None,
        "precision": len(used) / len(predicted) if predicted else None,
        "missed": sorted(actual.keys() - recovered), "false_positives": sorted(predicted.keys() - used),
        "unresolved": unresolved, "matches": matches, "comparisons": [], "ties": ties,
        "technique_coverage": len(supported) / len(techniques) if techniques else None,
        "unsupported_techniques": sorted(techniques - supported),
    }


def score(root: Path, truth_file: Path, comparisons=()) -> dict:
    meta = verify(root)
    baseline = read(root / "findings.json")
    raw = truth_file.read_bytes()
    truth = parse_truth(raw)
    result = evaluate(baseline, truth)
    result.update(run_id=meta["run_id"], manifest_sha256=meta["manifest_sha256"],
                  truth_sha256=hashlib.sha256(raw).hexdigest(), evaluated_at=now(),
                  tolerance_seconds=TOLERANCE)
    compared = set()
    for other in comparisons:
        variant = verify(other)
        if (variant["case_id"] != meta["case_id"] or meta["omitted"]
                or len(variant["omitted"]) != 1 or variant["input_id"] != meta["input_id"]
                or variant["versions"] != meta["versions"]
                or variant["config"] != {**meta["config"], "omit": variant["omitted"]}):
            raise ValueError("Comparison requires the same case and rules with one source omitted")
        source = variant["omitted"][0]
        if source in compared:
            raise ValueError(f"Duplicate comparison for {source}")
        compared.add(source)
        findings = read(other / "findings.json")
        stats = evaluate(findings, truth)
        result["comparisons"].append({
            "run_id": variant["run_id"], "omitted": variant["omitted"][0],
            "matched": stats["matched"], "same_second": stats["same_second"],
            "unresolved": len(stats["unresolved"]), "false_positives": len(stats["false_positives"]),
            "lost_actions": sorted(set(stats["missed"]) - set(result["missed"])),
            "gained_actions": sorted(set(result["missed"]) - set(stats["missed"])),
            "unresolved_claims": [f"{f['action']} ({f['object']})" for f in findings
                                  if f["assessment"] == "unresolved"],
        })
    folder = root / "evaluations"
    folder.mkdir(exist_ok=True)
    stamp = result["evaluated_at"].replace(":", "-")
    write(folder / f"{stamp}-{fingerprint(result)}.json", canonical(result) + "\n")
    return result


def latest(root: Path, meta: dict):
    path = max((root / "evaluations").glob("*.json"), default=None)
    if path is None:
        return None
    result = read(path)
    if (not path.stem.endswith(fingerprint(result))
            or result["manifest_sha256"] != meta["manifest_sha256"]):
        raise ValueError("Evaluation does not match this run")
    return result
