"""Offline release check. Run with Python 3.11+ in a checkout with dependencies installed."""

import json
from pathlib import Path, PurePosixPath
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    # A different checkout may be installed in editable mode in the shared environment.
    sys.path.insert(0, str(ROOT / "src"))

import revenant
from revenant.cli import experiment
from revenant.pipeline import digest, read, reconstruct, verify
from revenant.review import review


PRIVATE = {"cases", "runs", "scratch"}
EVIDENCE = {".evtx", ".dmp", ".raw", ".mem", ".vmem", ".img", ".dd", ".e01", ".vhd",
            ".vhdx", ".vmdk", ".cap", ".parquet", ".sqlite", ".bin"}
DEMO_FILES = {"validation/demo/actions.csv", *(f"fixtures/demo/{kind}.jsonl"
              for kind in ("windows", "memory", "network", "disk"))}


def check_paths(paths):
    """Inspect tracked names only. The demo is the sole bundled record set."""
    if not paths:
        raise ValueError("No tracked paths to check")
    for name in paths:
        path = PurePosixPath(name.replace("\\", "/").casefold())
        if (PRIVATE.intersection(path.parts)
                or any(part == ".env" or part.startswith(".env.") for part in path.parts)
                or any(s in EVIDENCE or s.startswith((".pcap", ".duckdb")) for s in path.suffixes)
                or (set(path.suffixes) & {".jsonl", ".csv"} and str(path) not in DEMO_FILES)):
            raise ValueError(f"Private or evidence path in Git index: {name!r}")


def check_hashes(run, expected):
    if set(expected) != {"timeline.csv", "findings.json"}:
        raise ValueError("Expected exactly the two canonical demo hashes")
    for name, checksum in expected.items():
        if digest(run / name) != checksum:
            raise ValueError(f"Canonical demo hash mismatch for {name}")


def check_demo(work):
    demo = ROOT / "fixtures/demo"
    case = demo / "manifest.json"
    expected = read(demo / "expected.json")
    study = work / "study"
    result = experiment(case, study, ROOT / "validation/demo/actions.csv")
    full = study / "full"
    meta = verify(full)
    check_hashes(full, expected)
    if not (result["total"] == result["matched"] == result["same_second"] == 5):
        raise ValueError("Expected five same-second demo matches")
    audit = review(full, work / "review.md", truth=ROOT / "validation/demo/actions.csv")
    if not audit["scored"] or audit["findings"] != 5 or not audit["citations"]:
        raise ValueError("Expected five scored and traceable findings")

    changes = {r["omitted"]: r for r in result["comparisons"]}
    if changes.keys() != {"disk", "memory", "network", "windows"}:
        raise ValueError("Incomplete demo source comparisons")
    reduced = study / "without-disk"
    variant = verify(reduced)
    saves = [f for f in read(reduced / "findings.json") if f["action"] == "file_save"]
    if (variant["run_id"] != changes["disk"]["run_id"] or variant["omitted"] != ["disk"]
            or changes["disk"]["lost_actions"] != ["A04"] or len(saves) != 1
            or saves[0]["assessment"] != "unresolved" or saves[0]["object"] != "Forecast.xlsx"):
        raise ValueError("Omitting disk must leave the document save unresolved")

    repeat = work / "repeat"
    other = reconstruct(case, repeat, launch_rule=meta["config"]["launch_rules"])
    if (other["run_id"] == meta["run_id"] or other["config_sha256"] != meta["config_sha256"]
            or other["input_id"] != meta["input_id"]):
        raise ValueError("Expected a fresh run with identical inputs and rules")
    check_hashes(repeat, expected)
    return {"matched": result["matched"], "total": result["total"], "same_second": result["same_second"],
            "traceable_findings": audit["findings"], "citations": audit["citations"],
            "without_disk": saves[0]["assessment"], "canonical_sha256": expected}


def main():
    try:
        if Path(revenant.__file__).resolve() != ROOT / "src/revenant/__init__.py":
            raise ValueError("REVENANT must be imported from this checkout")
        listing = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, check=True, capture_output=True)
        paths = listing.stdout.decode("utf-8").split("\0")[:-1]
        check_paths(paths)
        with tempfile.TemporaryDirectory(prefix="revenant-release-") as temp:
            report = check_demo(Path(temp))
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 1
    print(json.dumps({"version": revenant.__version__, "tracked_paths_checked": len(paths), **report}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
