"""The demo gate runs without downloading private cases or external datasets."""

import json
import subprocess

import pytest

from tools import verify_release as gate


def test_demo_release_gate_replays_and_checks_the_save(tmp_path):
    report = gate.check_demo(tmp_path)
    assert report["matched"] == report["total"] == report["same_second"] == 5
    assert report["traceable_findings"] == 5 and report["citations"] == 10
    assert report["without_disk"] == "unresolved"
    assert report["canonical_sha256"] == gate.read(gate.ROOT / "fixtures/demo/expected.json")
    assert (tmp_path / "review.md").is_file()
    repeat = tmp_path / "repeat"
    (repeat / "timeline.csv").write_text("changed")
    with pytest.raises(ValueError, match="timeline.csv"):
        gate.check_hashes(repeat, report["canonical_sha256"])
    with pytest.raises(ValueError, match="two canonical"):
        gate.check_hashes(repeat, {})


def test_release_paths_allow_only_the_reviewed_demo_records():
    gate.check_paths(["README.md", "validation/holdout/expected.json", "src/revenant/review.py",
                      "fixtures/demo/windows.jsonl", "validation/demo/actions.csv"])
    with pytest.raises(ValueError, match="No tracked paths"):
        gate.check_paths([])


@pytest.mark.parametrize("path", [
    "cases/session/record.txt", "RUNS/report.md", "web/scratch/files", r"private\cases\sample",
    ".env", "web/.env.local", "report/records.pcapng.gz", "events.EVTX", "capture.raw",
    "dump.mem", "case.duckdb.wal", "process.dmp", "evidence.parquet", "fixtures/demo/extra.jsonl",
    "private.csv", "locked.csv.zip",
])
def test_private_or_raw_paths_block_release(path):
    with pytest.raises(ValueError, match="Private or evidence path"):
        gate.check_paths(["README.md", path])


def test_missing_git_does_not_silently_skip_the_index(monkeypatch, capsys):
    def unavailable(*args, **kwargs):
        raise subprocess.CalledProcessError(128, ["git", "ls-files"])

    monkeypatch.setattr(subprocess, "run", unavailable)
    assert gate.main() == 1
    assert "git" in json.loads(capsys.readouterr().err)["error"]


def test_wrong_checkout_fails_before_demo(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(gate.revenant, "__file__", str(tmp_path / "elsewhere.py"))
    assert gate.main() == 1
    assert "this checkout" in json.loads(capsys.readouterr().err)["error"]
