"""Replay each population independently when the original inputs are available."""
from pathlib import Path

import pytest

from revenant import lab, study
from revenant.api import create_app
from revenant.datasets import westminster
from revenant.pipeline import digest, fingerprint, read, verify
from revenant.review import review

ROOT = Path(__file__).resolve().parents[1]


def snapshot(root):
    report, catalog = read(root / "benchmark.json"), read(root / "catalog.json")
    rows = {}
    for slug in catalog["cases"]:
        folder = root / slug
        runs = {}
        for path in sorted(folder.rglob("run-manifest.json")):
            meta = verify(path.parent)
            runs[path.parent.relative_to(folder).as_posix()] = {
                k: meta["outputs"][k] for k in ("findings.json", "timeline.csv")}
        rows[slug] = {"labels": digest(folder / "actions.csv"), "runs": runs}
    # The aggregate excludes run IDs, file paths and local evaluation timestamps.
    return {"overall": report["overall"], "benchmark_sha256": fingerprint(report),
            **({"legacy": report["baseline"]["overall"]} if "baseline" in report else {}),
            "sessions": rows}


def retrospective_snapshot(root):
    result = snapshot(root)
    return {"benchmark_sha256": result["benchmark_sha256"], "episode-1": result["overall"],
            "intent-1": result["legacy"],
            "sessions_sha256": {slug: fingerprint(row) for slug, row in result["sessions"].items()}}


def test_retrospective_replay(tmp_path):
    cache = ROOT / "cases" / "source-cache"
    populations = (westminster.PINS, westminster.HOLDOUT_PINS, westminster.PAIRED_PINS)
    if not all((cache / item["sha256"]).is_file() for pins in populations
               for group in pins.values() for item in group.values()):
        pytest.skip("Optional Westminster inputs not cached")
    out = tmp_path / "retrospective"
    study.build(out, cache, retrospective=True)
    assert retrospective_snapshot(out) == read(ROOT / "validation/v1/retrospective.json")
    create_app(library=out)


@pytest.mark.parametrize("population", ["paired", "lab"])
def test_v05_replay(tmp_path, population):
    out = tmp_path / population
    cache = ROOT / "cases" / "source-cache"
    if population == "paired":
        if not all((cache / item["sha256"]).is_file() for group in westminster.PAIRED_PINS.values()
                   for item in group.values()):
            pytest.skip("Optional Westminster inputs not cached")
        study.build(out, cache, paired=True)
    else:
        capture = ROOT / "cases" / "v05-repeat"
        if not capture.is_dir():
            pytest.skip("Local control capture unavailable")
        lab.build(capture, out)
    assert snapshot(out) == read(ROOT / "validation" / "v05" / (population + ".json"))
    create_app(library=out)
    for path in out.glob("*/run"):
        audit = review(path, path.parent / "review.md")
        assert audit["scored"] and audit["citations"] >= audit["findings"]
