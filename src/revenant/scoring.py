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
_STAMP = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.(\d+))?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)")


class _IntervalTruth(list):
    """Keep the CSV header's timing mode even for a key with zero rows."""


def _instant(value):
    utc = datetime.fromisoformat(value)
    if utc.tzinfo is None:
        raise ValueError("Reference time requires a UTC offset")
    return utc.astimezone(timezone.utc)


def _stamp(row):
    return _instant(row["utc"]).replace(microsecond=0)


def _key(row):
    return tuple(row[field] for field in IDENTITY)


def interval_bounds(start_utc, end_utc):
    """Validate both inclusive bounds without rounding across a boundary."""
    for text in (start_utc, end_utc):
        stamp = _STAMP.fullmatch(text) if isinstance(text, str) else None
        if not stamp or len(stamp[1] or "") > 6:
            raise ValueError("Interval bounds require seconds, a UTC offset and at most six fractional digits")
    start, end = _instant(start_utc), _instant(end_utc)
    if end < start:
        raise ValueError("Interval end precedes its start")
    return start, end


def _interval_groups(truth):
    groups = defaultdict(list)
    for row in truth:
        start, end = interval_bounds(row["utc"], row.get("end_utc"))
        groups[_key(row)].append((start, end, row["action_id"]))
    for windows in groups.values():
        windows.sort()
        for previous, current in zip(windows, windows[1:]):
            if current[0] <= previous[1]:
                raise ValueError(f"Overlapping inclusive intervals for {previous[2]} and {current[2]}")
    return groups


def parse_truth(raw: bytes) -> list[dict]:
    reader = csv.DictReader(StringIO(raw.decode("utf-8-sig")), strict=True)
    required = {*IDENTITY, "action_id", "utc"}
    fields = reader.fieldnames or []
    if len(fields) != len(set(fields)) or any(not name.strip() for name in fields):
        raise ValueError("Answer key headers must be unique and nonempty")
    if not required.issubset(fields):
        raise ValueError("Answer key requires " + ", ".join(sorted(required)))
    rows = _IntervalTruth() if "end_utc" in fields else []
    ids = set()
    for row in reader:
        if None in row or None in row.values() or any(not row[k].strip() for k in required - {"peer"}):
            raise ValueError(f"Invalid answer key row {reader.line_num}")
        if row["action_id"] in ids:
            raise ValueError(f"Duplicate reference {row['action_id']}")
        if not _STAMP.fullmatch(row["utc"]):
            raise ValueError("Reference timestamps require seconds and a UTC offset")
        _stamp(row)
        ids.add(row["action_id"])
        rows.append(row)
    if isinstance(rows, _IntervalTruth):
        _interval_groups(rows)
    return rows


def _interval_matches(truth, predicted):
    """Take the earliest eligible finding per disjoint interval, breaking ties by ID."""
    groups = _interval_groups(truth)
    predictions = defaultdict(list)
    for fid, row in predicted.items():
        if row["utc"] and row["precision"] in PRECISE:
            predictions[_key(row)].append((_instant(row["utc"]), fid))
    matches, ties = [], []
    for key, windows in sorted(groups.items()):
        candidates = sorted(predictions[key])
        index = 0
        for start, end, aid in windows:
            while index < len(candidates) and candidates[index][0] < start:
                index += 1
            first = index
            while index < len(candidates) and candidates[index][0] <= end:
                index += 1
            if first == index:
                continue
            if index - first > 1:
                ties.append({"action_id": aid, "finding_ids": [fid for _, fid in candidates[first:index]]})
            matches.append({
                "action_id": aid, "finding_id": candidates[first][1], "delta_seconds": None,
                "start_utc": start.isoformat().replace("+00:00", "Z"),
                "end_utc": end.isoformat().replace("+00:00", "Z"),
            })
    return matches, ties


def _point_matches(actual, predicted):
    """Prioritize exact UTC seconds, then maximize remaining chronological matches per identity."""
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
    return matches, ties


def evaluate(findings, truth):
    actual = {a["action_id"]: a for a in truth}
    predicted = {f["finding_id"]: f for f in findings if f["assessment"] != "unresolved"}
    unresolved = sorted(f["finding_id"] for f in findings if f["assessment"] == "unresolved")
    interval = isinstance(truth, _IntervalTruth) or any("end_utc" in row for row in truth)
    if interval:
        if len(actual) != len(truth):
            raise ValueError("Duplicate interval action ID")
        matches, ties = _interval_matches(truth, predicted)
    else:
        matches, ties = _point_matches(actual, predicted)
    used = {m["finding_id"] for m in matches}
    recovered = {m["action_id"] for m in matches}

    techniques = {a["technique"] for a in truth if a.get("technique")}
    supported = set()
    for match in matches:
        ref = actual[match["action_id"]]
        finding = predicted[match["finding_id"]]
        if ref.get("technique") and ref["technique"] == finding.get("technique") and finding["event_ids"]:
            supported.add(ref["technique"])
    exact = None if interval else sum(m["delta_seconds"] == 0 for m in matches)
    return {
        **({"timing": "interval", "tolerance_seconds": None} if interval else {}),
        "total": len(truth), "matched": len(matches), "same_second": exact,
        "recovery": exact / len(truth) if truth and not interval else None,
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
                  tolerance_seconds=None if result.get("timing") == "interval" else TOLERANCE)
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
