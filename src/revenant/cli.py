"""Command-line workflows for local case analysis."""

import argparse
import csv
import json
from pathlib import Path
import sys

import duckdb

from . import __version__, annotations
from .adapters import decode_json
from .datasets import DATASETS, build_library
from .datasets.westminster import SESSIONS
from .intake import SOURCES
from .pipeline import LAUNCH_RULES, reconstruct, verify, write
from .store import csv_text, query


def arguments():
    parser = argparse.ArgumentParser(prog="revenant", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run", help="Reconstruct one case in a fresh directory")
    run.add_argument("--omit", action="append", choices=sorted(SOURCES), default=[])
    experiment = commands.add_parser("experiment", help="Reconstruct full and reduced cases, then score")
    field = commands.add_parser("field-study", help="Compare a supplied two-host session with the synthetic demo")
    for cmd in (run, experiment, field):
        cmd.add_argument("--case", type=Path, required=True, help="Input manifest.json")
        cmd.add_argument("--out", type=Path, required=True, help="New output directory")
        cmd.add_argument("--mapping", type=Path, help="Independent analyst mapping-1 JSON")
    for cmd in (run, experiment):
        cmd.add_argument("--launch-rule", choices=LAUNCH_RULES, default="intent-1",
                         help="Use intent-1 (default), legacy launch-1 or experimental episode-1")
    check = commands.add_parser("verify", help="Verify a run manifest and all frozen artifacts")
    score = commands.add_parser("score", help="Evaluate frozen findings against a separate answer key")
    score.add_argument("--against", type=Path, action="append", default=[], help="Reduced run for comparison")
    for cmd in (score, experiment, field):
        cmd.add_argument("--truth", type=Path, required=True, help="Reference actions CSV")
    export = commands.add_parser("export", help="Export all matching observations to CSV")
    report = commands.add_parser("review", help="Audit citations and write a standalone Markdown report")
    report.add_argument("--out", type=Path, required=True, help="New Markdown file outside the run")
    report.add_argument("--truth", type=Path, help="Recheck the full-run score and show labeled technique evidence")
    for key in ("host", "source", "assessment", "q", "start", "end"):
        export.add_argument("--" + key, default="")
    export.add_argument("--out", type=Path, required=True, help="New CSV file")
    public = commands.add_parser("public", help="Prepare a library of verified public cases")
    public.add_argument("--out", type=Path, required=True)
    public.add_argument("--cache", type=Path, default=Path("cases/source-cache"))
    public.add_argument("--dataset", choices=DATASETS, action="append", help="Repeat to select multiple cases")
    public.add_argument("--download", action="store_true", help="Fetch missing pinned public sources via HTTPS")
    transfer = commands.add_parser("transfer", help="Check the intent rule on a separate unscored Plaso timeline")
    transfer.add_argument("--out", type=Path, required=True, help="Fresh output directory")
    transfer.add_argument("--cache", type=Path, default=Path("cases/source-cache"))
    transfer.add_argument("--download", action="store_true", help="Fetch only the pinned timeline range")
    lifecycle = commands.add_parser("lifecycle", help="Check recorded workstation locks and power events")
    lifecycle.add_argument("--out", type=Path, required=True, help="Fresh output directory")
    lifecycle.add_argument("--cache", type=Path, default=Path("cases/source-cache"))
    lifecycle.add_argument("--download", action="store_true", help="Fetch missing pinned Westminster CSVs")
    freeze = commands.add_parser("rulepilot", help="Freeze the pinned Windows recordings before external scoring")
    freeze.add_argument("--archive", type=Path, help="Published RulePilot ZIP, or use its cached digest")
    freeze.add_argument("--out", type=Path, required=True, help="Fresh output directory")
    external = commands.add_parser("rulepilot-score", help="Check external technique labels against frozen citations")
    external.add_argument("--archive", type=Path, help="Published RulePilot ZIP, or use its cached digest")
    external.add_argument("--frozen", type=Path, required=True, help="Complete rulepilot output directory")
    external.add_argument("--out", type=Path, required=True, help="New directory outside the frozen study")
    uwf = commands.add_parser("uwf", help="Audit abstentions on three labeled UWF-ZeekData24 flow partitions")
    uwf.add_argument("--out", type=Path, required=True, help="New report directory")
    uwf.add_argument("--cache", type=Path, default=Path("cases/source-cache"))
    uwf.add_argument("--download", action="store_true", help="Fetch missing pinned public flow CSVs")
    benchmark = commands.add_parser("benchmark", help="Score Westminster Windows sessions against independent action intervals")
    benchmark.add_argument("--out", type=Path, required=True, help="Fresh library directory")
    benchmark.add_argument("--cache", type=Path, default=Path("cases/source-cache"))
    population = benchmark.add_mutually_exclusive_group()
    population.add_argument("--session", choices=SESSIONS, action="append", help="Select development sessions")
    population.add_argument("--holdout", action="store_true", help="Evaluate both predeclared unused sessions")
    population.add_argument("--paired", action="store_true", help="Compare launch-1 and intent-1 on S1, S3 and S5")
    population.add_argument("--retrospective", action="store_true",
                            help="Compare intent-1 and episode-1 across all 12 previously examined sessions")
    benchmark.add_argument("--download", action="store_true", help="Fetch missing pinned public CSVs via HTTPS")
    collect = commands.add_parser("collect-lab", help="Collect four controlled loopback sessions on this machine")
    collect.add_argument("--out", type=Path, required=True, help="Fresh capture directory")
    replay = commands.add_parser("lab", help="Replay a complete lab capture offline and score the frozen runs")
    replay.add_argument("--capture", type=Path, required=True)
    replay.add_argument("--out", type=Path, required=True, help="Fresh analysis directory outside the capture")
    serve = commands.add_parser("serve", help="Serve one verified run or public library on 127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    target = serve.add_mutually_exclusive_group(required=True)
    target.add_argument("--run", type=Path)
    target.add_argument("--library", type=Path)
    for cmd in (check, score, export, report):
        cmd.add_argument("--run", type=Path, required=True)
    return parser


def describe(meta: dict):
    print(f"{meta['case_id']} / {meta['run_id']} | {meta['event_count']} observations | "
          f"{meta['finding_count']} findings | {sum(e['rejected'] for e in meta['evidence'])} rejected")


def _mapping(args):
    if args.mapping is None:
        return None
    for path in (args.case, getattr(args, "truth", None)):
        if path is not None and args.mapping.samefile(path):
            raise ValueError("Use separate files for the mapping, case and answer key")
    rules = decode_json(args.mapping.read_text(encoding="utf-8-sig"))
    annotations.validate(rules)
    return rules


def experiment(case: Path, out: Path, truth: Path, *, launch_rule="intent-1", mapping=None):
    """Use one baseline and a new run per source. Read labels only once all runs exist."""
    from .scoring import score

    out.mkdir(parents=True, exist_ok=False)
    full = out / "full"
    meta = reconstruct(case, full, launch_rule=launch_rule, mapping=mapping)
    variants = []
    for source in sorted({e["source"] for e in meta["evidence"]}):
        path = out / f"without-{source}"
        reconstruct(case, path, [source], launch_rule=launch_rule, mapping=mapping)
        variants.append(path)
    result = score(full, truth, variants)
    lines = ["# Evidence comparison", "", f"Case {meta['case_id']} · Reference actions {result['total']}",
             "", "| Source omitted | Matched | Same second | False positives | Unresolved |",
             "|---|---:|---:|---:|---:|",
             f"| None | {result['matched']} | {result['same_second'] if result['same_second'] is not None else 'N/A'} | "
             f"{len(result['false_positives'])} | {len(result['unresolved'])} |"]
    notes = []
    for row in result["comparisons"]:
        exact = row["same_second"] if row["same_second"] is not None else "N/A"
        lines.append(f"| {row['omitted']} | {row['matched']} | {exact} | "
                     f"{row['false_positives']} | {row['unresolved']} |")
        for key, label in (("lost_actions", "Lost"), ("gained_actions", "Gained"),
                           ("unresolved_claims", "Unresolved")):
            if row[key]:
                notes.append(f"- Without {row['omitted']} · {label} · {', '.join(row[key])}")
    lines += ["", *notes, "", "These results apply only to this case and its supplied reference labels.",
              "See each run's summary.md for the evidence and reasoning behind individual claims.", ""]
    write(out / "comparison.md", "\n".join(lines))
    return result


def main(argv=None):
    args = arguments().parse_args(argv)
    try:
        if args.command == "run":
            describe(reconstruct(args.case, args.out, args.omit, launch_rule=args.launch_rule,
                                 mapping=_mapping(args)))
        elif args.command == "verify":
            describe(verify(args.run))
            print("Run manifest and frozen outputs verified.")
        elif args.command == "review":
            from .review import review
            print(json.dumps(review(args.run, args.out, truth=args.truth)))
        elif args.command == "score":
            from .scoring import score
            print(json.dumps(score(args.run, args.truth, args.against), indent=2))
        elif args.command == "field-study":
            from .field import build
            result = build(args.case, args.truth, args.out, mapping=_mapping(args))
            print(json.dumps({k: result[k]["metrics"] for k in ("field", "control")}, indent=2))
        elif args.command == "experiment":
            print(json.dumps(experiment(args.case, args.out, args.truth, launch_rule=args.launch_rule,
                                        mapping=_mapping(args)), indent=2))
        elif args.command == "export":
            verify(args.run)
            result = query(args.run, host=args.host, source=args.source, assessment=args.assessment,
                           q=args.q, start=args.start, end=args.end)
            write(args.out, csv_text(result["items"]))
            print(f"Exported {result['total']} observations.")
        elif args.command == "public":
            print(json.dumps(build_library(args.out, args.cache, args.dataset or DATASETS,
                                           download=args.download), indent=2))
        elif args.command == "transfer":
            from .datasets.transfer import build
            print(json.dumps(build(args.out, args.cache, args.download), indent=2))
        elif args.command == "lifecycle":
            from .datasets.lifecycle import build
            report = build(args.out, args.cache, args.download)
            print(json.dumps(report, indent=2))
        elif args.command == "rulepilot":
            from .datasets.rulepilot import freeze
            report = freeze(args.out, args.archive)
            print(json.dumps(report, indent=2))
        elif args.command == "rulepilot-score":
            from .datasets.rulepilot_score import evaluate
            report = evaluate(args.frozen, args.out, args.archive)
            print(json.dumps({k: report[k] for k in ("totals", "all", "planned")}, indent=2))
        elif args.command == "uwf":
            from .datasets.uwf import build
            print(json.dumps(build(args.out, args.cache, args.download)["overall"], indent=2))
        elif args.command == "benchmark":
            from .study import build
            result = build(args.out, args.cache, args.session, args.download,
                           holdout=args.holdout, paired=args.paired, retrospective=args.retrospective)
            print(json.dumps({"case_count": result["case_count"], "timing": result["timing"],
                              **({"baseline": result["baseline"]["overall"]} if "baseline" in result else {}),
                              "overall": result["overall"]}, indent=2))
        elif args.command == "collect-lab":
            from .lab import capture
            receipt = capture(args.out)
            print(f"Collected {len(receipt['sessions'])} controlled sessions in {args.out}")
        elif args.command == "lab":
            from .lab import build
            result = build(args.capture, args.out)
            print(json.dumps({k: result[k] for k in ("case_count", "overall", "controls", "by_action")}, indent=2))
        elif args.command == "serve":
            import uvicorn
            from .api import create_app, WEB
            if not (WEB / "index.html").is_file():
                raise ValueError("Build the dashboard first with npm run build in web/")
            if not 1 <= args.port <= 65535:
                raise ValueError("Invalid port")
            uvicorn.run(create_app(args.run, library=args.library), host="127.0.0.1", port=args.port)
    except (OSError, ValueError, OverflowError, duckdb.Error, csv.Error) as exc:
        print(f"revenant: {exc}", file=sys.stderr)
        return 1
    return 0
