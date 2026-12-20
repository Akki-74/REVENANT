"""Pool verified session scores without ever matching actions across cases."""

from collections import defaultdict

from .intake import SOURCES
from .scoring import TOLERANCE, interval_bounds


def _metrics(total, matched, same_second, false_positives, unresolved):
    counts = (total, matched, false_positives, unresolved)
    if (any(type(n) is not int or n < 0 for n in counts)
            or not total or matched > total
            or (same_second is not None and (type(same_second) is not int or not 0 <= same_second <= matched))):
        raise ValueError("Expected a nonempty answer key and consistent action counts")
    predicted = matched + false_positives
    return {
        "total": total, "predicted": predicted, "matched": matched,
        "same_second": same_second, "false_positives": false_positives,
        "missed": total - matched, "unresolved": unresolved,
        "precision": matched / predicted if predicted else None,
        "recall": matched / total, "f1": 2 * matched / (predicted + total),
        "recovery": same_second / total if same_second is not None else None,
    }


def _pool(rows):
    # Recompute each ratio from pooled populations, never from per-session rates.
    keys = ("total", "matched", "false_positives", "unresolved")
    pooled = {k: sum(row[k] for row in rows) for k in keys}
    exact = None if rows[0]["same_second"] is None else sum(row["same_second"] for row in rows)
    return _metrics(**pooled, same_second=exact)


def _baseline(meta, result):
    interval = result.get("timing") == "interval"
    if (result["run_id"] != meta["run_id"]
            or result["manifest_sha256"] != meta["manifest_sha256"]
            or result["tolerance_seconds"] != (None if interval else TOLERANCE)
            or (result["same_second"] is None) != interval):
        raise ValueError("Evaluation does not match the frozen run or scoring rules")
    metrics = _metrics(result["total"], result["matched"], result["same_second"],
                       len(result["false_positives"]), len(result["unresolved"]))
    matches = result["matches"]
    if interval:
        if result["recovery"] is not None or any(m["delta_seconds"] is not None for m in matches):
            raise ValueError("Interval labels cannot establish exact seconds")
        for match in matches:
            interval_bounds(match["start_utc"], match["end_utc"])
    elif (sum(m["delta_seconds"] == 0 for m in matches) != metrics["same_second"]
          or any(abs(m["delta_seconds"]) > TOLERANCE for m in matches)):
        raise ValueError("Inconsistent point timing counts")
    actions = [m["action_id"] for m in matches] + result["missed"]
    findings = ([m["finding_id"] for m in matches]
                + result["false_positives"] + result["unresolved"])
    if (len(matches) != metrics["matched"]
            or len(set(actions)) != len(actions) or len(actions) != metrics["total"]
            or len(set(findings)) != len(findings) or len(findings) != meta["finding_count"]):
        raise ValueError("Evaluation does not account for actions and findings one-to-one")
    return metrics


def _case(entry, seen):
    meta, result = entry["meta"], entry["result"]
    label_source = entry["label_source"]
    scope = entry.get("scope", "")
    if (entry.get("independent") is not True or meta["kind"] not in {"public", "local", "lab"}
            or not isinstance(label_source, str) or not label_source.strip()
            or not isinstance(scope, str)):
        raise ValueError("Expected independent label provenance for a nonsynthetic session")

    def reserve(field, value):
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"Missing {field}")
        key = value.strip().casefold()
        if key in seen[field]:
            raise ValueError(f"Overlapping {field} in benchmark")
        seen[field].add(key)

    reserve("case_id", meta["case_id"])
    reserve("session_id", entry["session_id"])
    reserve("run_id", meta["run_id"])
    # Reused bytes can also leak labels across roles, e.g. truth for one session
    # reappearing as evidence in another.
    reserve("input digest", meta["input_id"])
    reserve("input digest", result["truth_sha256"])
    sources = set()
    for item in meta["evidence"]:
        if item["status"] != "verified" or item["source"] not in SOURCES:
            raise ValueError("Expected verified case evidence")
        if item["accepted"] > 0:
            reserve("input digest", item["sha256"])
            sources.add(item["source"])
        elif entry.get("empty_projections") and item["read"] == 0:
            # A pinned full export with no in-scope rows is still an omission
            # condition. Empty projection bytes cannot identify that export.
            reserve("input digest", entry["empty_projections"][item["source"]])
            sources.add(item["source"])
    if meta["omitted"] or len(sources) < 2:
        raise ValueError("Expected a full run with at least two contributing sources")

    metrics = _baseline(meta, result)
    comparisons = result["comparisons"]
    if len(comparisons) != len(sources) or {c["omitted"] for c in comparisons} != sources:
        raise ValueError("Expected exactly one ablation per contributing source")
    ablations = []
    for row in sorted(comparisons, key=lambda c: c["omitted"]):
        reserve("run_id", row["run_id"])
        if (row["same_second"] is None) != (metrics["same_second"] is None):
            raise ValueError("Inconsistent ablation timing")
        values = _metrics(metrics["total"], row["matched"], row["same_second"],
                          row["false_positives"], row["unresolved"])
        ablations.append({"omitted": row["omitted"], "metrics": values})
    return {
        "case_id": meta["case_id"], "session_id": entry["session_id"],
        "label_source": label_source, "scope": scope, "sources": sorted(sources),
        "metrics": metrics, "ablations": ablations,
    }


def aggregate(cases) -> dict:
    """Aggregate verified full-run metadata and its score() result per session.

    Each entry supplies meta, result, session_id, label_source, independent=True
    and optional scope. The caller establishes independence from the collection
    protocol. Digest checks detect exact reuse but cannot prove independence.
    """
    seen, rows, rules = defaultdict(set), [], None
    timing = None
    try:
        for entry in cases:
            mode = entry["result"].get("timing", "point")
            if mode not in ("point", "interval") or (timing is not None and mode != timing):
                raise ValueError("Incompatible label timing across sessions")
            timing = mode
            row = _case(entry, seen)
            meta = entry["meta"]
            config = {k: v for k, v in meta["config"].items() if k != "clock_offsets_ms"}
            current = meta["versions"]["revenant"], config
            if rules is not None and current != rules:
                raise ValueError("Incompatible reconstruction rules across sessions")
            rules = current
            rows.append(row)
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError("Malformed benchmark entry or evaluation") from exc
    if not rows:
        raise ValueError("At least one independently labeled session is required")
    rows.sort(key=lambda row: row["case_id"])
    groups = defaultdict(list)
    for row in rows:
        for variant in row["ablations"]:
            groups[variant["omitted"]].append((row["metrics"], variant["metrics"]))
    # A source may be available in only a subset. Pair each reduced run with
    # its own full run so the comparison has identical reference populations.
    ablations = [
        {"omitted": source, "case_count": len(pairs),
         "baseline": _pool([a for a, _ in pairs]), "metrics": _pool([b for _, b in pairs])}
        for source, pairs in sorted(groups.items())
    ]
    return {"case_count": len(rows), "tolerance_seconds": None if timing == "interval" else TOLERANCE,
            **({"timing": timing} if timing == "interval" else {}),
            "overall": _pool([row["metrics"] for row in rows]),
            "cases": rows, "ablations": ablations}
