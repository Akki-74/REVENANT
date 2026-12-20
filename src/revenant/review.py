"""Prepare a standalone reviewer report from a frozen run and its latest score."""

from collections import Counter
from hashlib import sha256
from html import escape
import json
from pathlib import Path
import re

import duckdb

from .intake import custody_entries
from .pipeline import fingerprint, read, verify, write
from .scoring import evaluate, latest, parse_truth


def _text(value):
    """Keep evidence names and free text literal, even in Markdown table cells."""
    text = escape(" ".join(str(value).split()), quote=False)
    return re.sub(r"([\\`*\[\]|])", r"\\\1", text)


def _names(values):
    return ", ".join(map(_text, values)) or "None"


def _rate(value):
    return "N/A" if value is None else f"{value:.2%}"


def _citations(run, findings, evidence):
    """Check both directions of the JSON → database → verified input relationship."""
    expected = Counter()
    for f in findings:
        if not f["event_ids"]:
            raise ValueError(f"Missing support for {f['finding_id']}")
        for relation in ("event_ids", "conflicts"):
            for event in f[relation]:
                expected[f["finding_id"], relation, event, f["assessment"]] += 1

    references = {}
    with duckdb.connect(str(run / "case.duckdb"), read_only=True) as db:
        rows = db.execute("""
            SELECT finding_id, relation, event_id, assessment, evidence_id, locator,
                   host, source, kind, object, utc, time_meaning, details
            FROM citations LEFT JOIN events USING (event_id)
        """).fetchall()
    if Counter(row[:4] for row in rows) != expected:
        raise ValueError("Finding citations disagree with the frozen database")
    for _, _, event, _, key, line, host, source, kind, obj, utc, meaning, details in rows:
        item = evidence.get(key)
        if (not item or item["status"] != "verified" or item["host"] != host
                or item["source"] != source or not re.fullmatch(r"line:[1-9]\d*", line or "")):
            raise ValueError(f"Unresolvable evidence location for {event}")
        fields = json.loads(details)
        location = f"{key} · {item['path']} · {line}"
        if fields.get("source_locator"):
            location += f" · {fields.get('input_key', 'original')} {fields['source_locator']}"
        references[event] = _text(f"{location} · {host} · {kind} · {obj} · "
                                   f"{utc or 'Undated'} ({meaning}) · {event}")
    return references, len(rows)


def _custody(run, meta, evidence):
    previous = None
    events, transfers = [], []
    stages = Counter()
    with (run / "custody.jsonl").open(encoding="utf-8") as ledger:
        for line in ledger:
            entry = json.loads(line)
            checksum = entry.pop("entry_sha256")
            item = evidence.get(entry["evidence_id"])
            if (entry["previous"] != previous or fingerprint(entry) != checksum
                    or entry["run_id"] != meta["run_id"] or not item or entry["sha256"] != item["sha256"]):
                raise ValueError("Custody history does not match this run")
            previous = checksum
            events.append({k: v for k, v in entry.items() if k not in ("previous", "run_id")})
            if entry["stage"] != "transfer":
                stages[entry["at"], entry["stage"]] += 1
    times = {stage: at for at, stage in stages}
    expected = custody_entries(meta["evidence"], meta["created_at"], times.get("verification"), times.get("analysis"))
    if events != list(expected):
        raise ValueError("Custody entries disagree with the manifest")
    for event in events:
        if event["stage"] == "transfer":
            note = " · " + _text(event["note"]) if "note" in event else ""
            transfers.append(f"- {_text(event['at'])} · {_text(event['evidence_id'])} · "
                             f"{_text(event['from'])} → {_text(event['to'])}{note}")
    return ["### Prior transfers declared by the supplier", "",
            *(transfers or ["No prior transfers declared."]), "", "### Local handling", "",
            *(f"- {_text(at)} · {_text(stage)} · {count} entries" for (at, stage), count in stages.items())]


def _evaluation(meta, findings, result):
    if result is None:
        return ["Not evaluated. No answer key was used for this report."]
    unresolved = [f["finding_id"] for f in findings if f["assessment"] == "unresolved"]
    matches = result["matches"]
    predictions = [m["finding_id"] for m in matches] + result["false_positives"]
    actions = [m["action_id"] for m in matches] + result["missed"]
    if (result["run_id"] != meta["run_id"] or result["matched"] != len(matches)
            or len(actions) != result["total"] or len(set(actions)) != len(actions)
            or sorted(unresolved) != sorted(result["unresolved"])
            or Counter(predictions + unresolved) != Counter(f["finding_id"] for f in findings)):
        raise ValueError("Evaluation does not account for this run's actions and findings")

    lines = [f"Scored {_text(result['evaluated_at'])} · {len(matches)}/{len(actions)} matched · "
             f"Precision {_rate(result['precision'])} · {len(result['false_positives'])} false positives · "
             f"{len(unresolved)} unresolved and excluded from precision.", ""]
    if result.get("timing") == "interval":
        lines.append("Inclusive reference intervals. Same-second recovery is unmeasured.")
    else:
        lines.append(f"Same-second recovery {_rate(result['recovery'])} · {result['same_second']} "
                     f"of {len(actions)} reference actions. Matching tolerance ±{result['tolerance_seconds']} UTC seconds.")
    lines += ["", f"- Missed actions · {_names(result['missed'])}",
              f"- False positives · {_names(result['false_positives'])}",
              f"- Recorded ties · {len(result['ties'])}",
              f"- ATT&CK coverage · {_rate(result['technique_coverage'])}",
              f"- Unsupported techniques · {_names(result['unsupported_techniques'])}",
              f"- Answer key SHA-256 · {_text(result['truth_sha256'])}",
              f"- Evaluation fingerprint · {fingerprint(result)}"]
    if result["comparisons"]:
        lines += ["", "### Changes after source omission", "",
                  "Counts and changes come from the saved evaluation. Each comparison uses the same labels.", ""]
        for row in result["comparisons"]:
            lines += [f"**Without {_text(row['omitted'])}** · Run {_text(row['run_id'])} · "
                      f"{row['matched']}/{len(actions)} matched · {row['false_positives']} false positives · "
                      f"{row['unresolved']} unresolved", "",
                      f"- Lost actions · {_names(row['lost_actions'])}",
                      f"- Gained actions · {_names(row['gained_actions'])}",
                      f"- Unresolved claims · {_names(row['unresolved_claims'])}", ""]
    return lines


def _recheck(path, findings, result):
    raw = path.read_bytes()
    if result is None or sha256(raw).hexdigest() != result["truth_sha256"]:
        raise ValueError("Reference file does not match the latest evaluation")
    truth = parse_truth(raw)
    actual = evaluate(findings, truth)
    if any(result.get(k) != v for k, v in actual.items() if k != "comparisons"):
        raise ValueError("Saved evaluation differs from the recomputed score")
    lines = ["", "### Independent score check", "",
             "The reference file digest and full-run score agree with the saved evaluation. "
             "Source omissions use the saved comparison results."]
    annotated = [a for a in truth if a.get("technique")]
    if not annotated:
        return lines + ["", "No reference techniques supplied. Coverage is unmeasured."]
    matched = {m["action_id"]: m["finding_id"] for m in actual["matches"]}
    index = {f["finding_id"]: f for f in findings}
    lines += ["", "### ATT&CK evidence by reference action", "",
              "| Technique | Reference action | Support | Cited finding |", "|---|---|---|---|"]
    for action in annotated:
        key = action["action_id"]
        finding = index.get(matched.get(key))
        supported = finding and finding.get("technique") == action["technique"] and finding["event_ids"]
        status = "Supported" if supported else "Unsupported"
        link = f"[{finding['finding_id']}](#{finding['finding_id']})" if supported else "—"
        lines.append(f"| {_text(action['technique'])} | {_text(key)} | {status} | {link} |")
    return lines


def review(run: Path, out: Path, *, truth: Path | None = None) -> dict:
    """Audit every supporting and conflicting record before publishing a new report."""
    if out.resolve().is_relative_to(run.resolve()):
        raise ValueError("Write the report outside the frozen run")
    meta = verify(run)
    findings = read(run / "findings.json")
    evidence = {e["evidence_id"]: e for e in meta["evidence"]}
    if len(findings) != meta["finding_count"] or len({f["finding_id"] for f in findings}) != len(findings):
        raise ValueError("Unexpected finding count or duplicate finding ID")
    refs, count = _citations(run, findings, evidence)
    result = latest(run, meta)
    evaluation = _evaluation(meta, findings, result)
    if truth is not None:
        evaluation.extend(_recheck(truth, findings, result))
    matches = {m["finding_id"]: m["action_id"] for m in result["matches"]} if result else {}
    traceability = "100.00%" if findings else "N/A"
    lines = [
        f"# {_text(meta['title'])}", "",
        f"Case {_text(meta['case_id'])} · {_text(meta['kind'])} · Run {_text(meta['run_id'])}", "",
        f"{meta['event_count']} observations · {len(findings)} findings · {count} citations · "
        f"Finding traceability {traceability}", "",
        "Traceability covers frozen observations and their input locations. "
        "The original evidence files remain unopened.", "",
        "## Evidence and gaps", "", f"Excluded sources · {_names(meta['omitted'])}", "",
        "| Evidence | Host | Source | File | Status | Accepted | Skipped | Rejected | Correction |",
        "|---|---|---|---|---|---:|---:|---:|---:|",
    ]
    for item in evidence.values():
        cells = [_text(item[k]) for k in ("evidence_id", "host", "source", "path", "status",
                                          "accepted", "skipped", "rejected")]
        lines.append("| " + " | ".join(cells) + f" | {item['clock_offset_ms']:+} ms |")
    lines += ["", *(_text(text) for text in meta["limitations"]), "",
              "## Custody history", "", *_custody(run, meta, evidence), "",
              "## Evaluation", "", *evaluation, "", "## Findings in UTC order", ""]
    if not findings:
        lines.append("No supported action was inferred.")
    for f in findings:
        key = f["finding_id"]
        route = f["host"] + (" → " + f["peer"] if f["peer"] else "")
        lines += [f'<a id="{escape(key, quote=True)}"></a>', "",
                  f"### {_text(f['action'])} · {_text(f['object'])}", "",
                  f"{_text(f['utc'] or 'Undated')} · {_text(f['precision'])} · {_text(route)} · "
                  f"{_text(f['assessment'])} · Rule {_text(f['rule_version'])}", "",
                  f"Finding {_text(key)}" + (f" · Matched action {_text(matches[key])}" if key in matches else ""),
                  "", _text(f["rationale"]), ""]
        if f.get("technique_rule"):
            lines += [f"Analyst attribution · {_text(f['technique'])} · {_text(f['technique_rule'])}",
                      "", _text(f["technique_rationale"]), ""]
        for relation, label in (("event_ids", "Support"), ("conflicts", "Conflict")):
            lines.extend(f"- {label} · {refs[event]}" for event in f[relation])
        lines.append("")
    lines += ["", "## Reproduction", "", " · ".join(f"{_text(k)} {_text(v)}" for k, v in meta["versions"].items()),
              "", "Compare the timeline and findings SHA-256 values across repeated reconstructions.", "",
              f"- Input manifest · {meta['input_id']}", f"- Configuration · {meta['config_sha256']}",
              f"- Run manifest · {meta['manifest_sha256']}"]
    if "mapping_sha256" in meta["config"]:
        lines.append(f"- Analyst mapping · {meta['config']['mapping_sha256']}")
    for name in ("timeline.csv", "findings.json", "custody.jsonl"):
        lines.append(f"- {name} · {meta['outputs'][name]}")
    for item in evidence.values():
        lines.append(f"- {_text(item['evidence_id'])} · {_text(item['collector'])} · "
                     f"{_text(item['collected_at'])} · {item['sha256']}")
    for origin in meta["provenance"]:
        lines.append(f"- {_text(origin['title'])} · {_text(origin['url'])} · {origin['sha256']}")
    write(out, "\n".join(lines) + "\n")
    return {"findings": len(findings), "citations": count, "scored": result is not None}
