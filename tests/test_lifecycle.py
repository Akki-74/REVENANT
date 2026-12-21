"""Verify projection, diary separation and the optional public replay."""

import json
from pathlib import Path

import pytest

from revenant.cli import main
from revenant.datasets import lifecycle as study
from revenant.pipeline import read, verify

ROOT = Path(__file__).resolve().parents[1]
HEADER = b"EventId,EventRecordId,TimeCreated,Provider,Channel,Computer,Payload\n"
ROWS = (HEADER +
        b"12,7,2026-06-03 10:00:00.0000000,Microsoft-Windows-Wininit,System,private,user\n"
        b"12,8,2026-06-03 10:00:01.8000000,Microsoft-Windows-Kernel-General,System,private,user\n"
        b"1074,6,2026-06-02 09:00:02.0000000,User32,System,private,user\n")


def test_project_uses_latest_day_and_provider_without_payload():
    day, rows = study.project("s10", ROWS)
    assert day == "2026-06-03" and len(rows) == 1
    assert rows[0]["details"]["source_locator"] == "line:3"
    assert "private" not in json.dumps(rows) and "user" not in json.dumps(rows)
    assert study.project("s6", ROWS)[1] == []
    with pytest.raises(ValueError, match="Empty"):
        study.project("s6", HEADER)


def test_both_runs_frozen_before_either_diary_including_empty_projection(tmp_path, monkeypatch, capsys):
    out = tmp_path / "out"
    refs = {study.reference(s, role)["url"]: (s, role) for s in study.TASKS for role in ("events", "logger")}
    opened = []

    def acquire(ref, cache, download):
        slug, role = refs[ref["url"]]
        if role == "events":
            assert not opened
            return ROWS
        assert len(list(tmp_path.rglob("run-manifest.json"))) == 2
        opened.append(slug)
        lines = ["Action,Phase,UTC"]
        for i, action in enumerate(study.TASKS[slug]):
            for phase in ("start", "end"):
                lines.append(f"{action},{phase},2026-06-03T10:00:0{i}.{'1' if phase=='start' else '9'}Z")
        return "\n".join(lines).encode()

    monkeypatch.setattr(study, "acquire", acquire)
    assert main(["lifecycle", "--out", str(out)]) == 0
    assert opened == ["s6", "s10"]
    result = read(out / "results.json")
    assert json.loads(capsys.readouterr().out) == result
    assert result["cases"]["s6"]["matched"] == 0
    assert result["cases"]["s10"]["matched"] == 1
    assert result["cases"]["s10"]["same_second"] is None
    assert verify(out / "s10/run")["config"]["transition_rules"] == "transition-1"
    assert main(["lifecycle", "--out", str(out)]) == 1


def test_invalid_diary_leaves_no_report(tmp_path, monkeypatch):
    out = tmp_path / "out"
    monkeypatch.setattr(study, "acquire", lambda ref, *_: ROWS if "EvtxECmd" in ref["url"]
                        else b"Action,Phase,UTC\nA03,end,2026-01-01T00:00:00Z\n")
    with pytest.raises(ValueError, match="sequence"):
        study.build(out, tmp_path)
    assert not out.exists()


def test_pinned_lifecycle_replay(tmp_path):
    cache = ROOT / "cases/source-cache"
    if not all((cache / pin["sha256"]).is_file() for group in study.PINS.values() for pin in group.values()):
        pytest.skip("Optional Westminster state transition inputs not cached")
    result = study.build(tmp_path / "replay", cache)
    assert result == read(ROOT / "validation/v1/lifecycle.json")
