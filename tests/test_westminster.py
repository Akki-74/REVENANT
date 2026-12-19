"""Offline checks for the independent logger and unwindowed Windows inputs."""

import csv
from io import StringIO
import json
from pathlib import Path

import pytest

from revenant.datasets import westminster as study
from revenant.intake import load_case
from revenant.scoring import parse_truth

CACHE = Path(__file__).resolve().parents[1] / "cases" / "source-cache"


def _security(records):
    output = StringIO()
    writer = csv.writer(output)
    writer.writerow(("EventId", "Channel", "Provider", "TimeCreated", "EventRecordId", "Payload"))
    for n, (day, image, parent) in enumerate(records):
        data = [{"@Name": k, "#text": v} for k, v in (
            ("NewProcessName", "C:\\private\\" + image), ("ParentProcessName", parent),
            ("NewProcessId", "0x17"), ("SubjectUserName", "redact-me"))]
        writer.writerow((4688, "Security", "Microsoft-Windows-Security-Auditing",
                         day + " 10:11:12.1234567", n, json.dumps({"EventData": {"Data": data}})))
    return output.getvalue().encode()


def test_evidence_uses_security_day_without_looking_at_diary(tmp_path, monkeypatch):
    blobs = {
        "security": _security([("2026-02-01", "notepad.exe", "explorer.exe"),
                               ("2026-02-02", "CalculatorApp.EXE", "sihost.exe"),
                               ("2026-02-02", "chrome.exe", "chrome.exe")]),
        "prefetch": b"RunTime,ExecutableName\n2026-02-01 10:11:12,Calc.exe\n2026-02-02 10:11:13,calc.exe\n",
    }
    lookup = {v["sha256"]: k for k, v in study.PINS["s2"].items()}
    monkeypatch.setattr(study, "acquire", lambda ref, *_: blobs[lookup[ref["sha256"]]])
    data = load_case(study.evidence("s2", tmp_path / "evidence", tmp_path, False))
    assert sorted((e["kind"], e["object"]) for e in data["events"]) == [
        ("child_start", "chrome.exe"), ("prefetch_run", "calc.exe"), ("shell_launch", "calc.exe")]
    assert not data["rejections"]
    assert all(token not in str(data) for token in ("private", "redact-me", "ground_truth"))
    assert all(row["details"]["source_locator"].startswith("line:") for row in data["events"])


def test_session_fence_includes_out_of_scope_programs():
    with pytest.raises(ValueError, match="last recorded day"):
        study._security(_security([("2026-02-01", "notepad.exe", "explorer.exe"),
                                  ("2026-02-02", "unrelated.exe", "parent.exe")]), study.BASELINE)


def test_labels_round_inward_without_relaxing_boundaries(monkeypatch):
    data = (b"Action,Phase,UTC,Note\nA04,start,2026-01-02T10:00:00.9999999Z,launch\n"
            b"A04,end,2026-01-02T10:00:09.0000009Z,end\n")
    monkeypatch.setattr(study, "acquire", lambda *_: data)
    [key] = parse_truth(study.labels("s4-r1", CACHE, False).encode())
    assert (key["utc"], key["end_utc"]) == ("2026-01-02T10:00:01.000000Z", "2026-01-02T10:00:09.000000Z")
    with pytest.raises(ValueError, match="out of order"):
        data = data.replace(b"start", b"end")
        study.labels("s4-r1", CACHE, False)


def test_registry_excludes_derived_and_windowed_data():
    pins = [v for item in study.PINS.values() for v in item.values()]
    assert len({pin["sha256"] for pin in pins}) == 21
    for pin in pins:
        assert "windowed" not in pin["path"]
        assert pin["path"].endswith(("_Timeline.csv", "_EvtxECmd_Output.csv", "ground_truth.csv"))


@pytest.mark.parametrize("slug", study.SESSIONS)
def test_pinned_study_session(tmp_path, slug):
    if any(not (CACHE / v["sha256"]).is_file() for v in study.PINS[slug].values()):
        pytest.skip("Optional Westminster source cache unavailable")
    data = load_case(study.evidence(slug, tmp_path / "evidence", CACHE, False))
    assert not data["rejections"]
    assert {e["source"] for e in data["events"]} == {"windows", "disk"}
    assert len(data["events"]) == (156 if slug == "s2" else 2)
    assert len(parse_truth(study.labels(slug, CACHE, False).encode())) == (18 if slug == "s2" else 1)
