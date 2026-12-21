"""External labels are never allowed to supply predictions or determine the time window."""

from pathlib import Path
from zipfile import ZipFile

import pytest

from revenant.cli import main
from revenant.datasets import rulepilot as rp, rulepilot_score as scorer
from revenant.pipeline import fingerprint, read


ROOT = Path(__file__).resolve().parents[1]
VALIDATION = ROOT / "validation/v1"
LABEL = b"""LogName=Microsoft-Windows-Sysmon/Operational
SourceName=Microsoft-Windows-Sysmon
ComputerName=example.invalid
EventCode=1
RecordNumber=1042
UtcTime: 2025-01-01 00:00:01.123
ProcessGuid: {synthetic-guid}
ProcessId: 11
Image: D:\\Example\\example.exe
CommandLine: omitted-example
"""


def entry(**overrides):
    return {"slug": "recording-01", "finding": "f-1", "event_id": "ev-1", "technique": "T0000",
            "record": 1042, "host": rp.identity("EXAMPLE.INVALID"), "time": "2025-01-01T00:00:01.123Z",
            "pid": 11, "process": rp.identity("synthetic-guid"),
            "image": rp.identity(r"d:\example\example.exe"), **overrides}


def test_raw_references_collapse_only_identical_copies_and_keep_positions():
    other = LABEL.replace(b"EventCode=1", b"EventCode=5").replace(b"1042", b"1043")
    summary, links = scorer.compare("T0000", [entry()], scorer.references(LABEL * 2 + other))
    assert summary["raw"] == 3 and summary["unique"] == 2 and summary["duplicates"] == 1
    assert summary["process_labels"] == summary["exact"] == summary["non_process"] == 1
    assert summary["predictions"] == 1 and summary["unlinked_predictions"] == 0
    assert links[0]["positions"] == [1, 2] and links[0]["event_id"] == "ev-1"
    assert "omitted-example" not in str(links) and "example.invalid" not in str(links)


@pytest.mark.parametrize("changes,status", [
    ({"record": 1043}, "missing"), ({"pid": 0}, "conflict"), ({"host": "other"}, "conflict"),
    ({"process": "other"}, "conflict"), ({"image": "other"}, "conflict"),
    ({"time": "2025-01-01T00:00:01.124Z"}, "conflict"),
    ({"technique": "T0001"}, "different"), ({"technique": None}, "abstained"),
])
def test_same_second_and_finding_presence_do_not_establish_agreement(changes, status):
    stats, links = scorer.compare("T0000", [entry(**changes)], scorer.references(LABEL))
    assert stats[status] == 1 and links[0]["status"] == status and not stats["exact"]
    assert stats["unlinked_predictions"] == int(status in {"missing", "conflict"})


def test_two_possible_citations_never_earn_credit_by_order():
    records = [entry(), entry(slug="recording-02", technique="T0001")]
    result = scorer.compare("T0000", records, scorer.references(LABEL))
    assert result == scorer.compare("T0000", records[::-1], scorer.references(LABEL))
    assert result[0]["ambiguous"] == 1 and result[0]["exact"] == 0
    assert result[0]["unlinked_predictions"] == 2


@pytest.mark.parametrize("blob", [b"", LABEL + b"RecordNumber=3\n",
                                   LABEL.replace(b"ProcessId:", b"Other:"),
                                   LABEL.replace(b"RecordNumber=1042", b"RecordNumber=x"),
                                   LABEL + LABEL.replace(b"01.123", b"01.456")])
def test_incomplete_or_conflicting_references_are_not_silently_dropped(blob):
    with pytest.raises(ValueError):
        scorer.compare("T0000", [entry()], scorer.references(blob))


def test_fingerprint_and_final_recording_are_checked_before_answers(tmp_path, monkeypatch):
    frozen = tmp_path / "frozen"
    frozen.mkdir()
    out = tmp_path / "report"
    (frozen / "frozen.json").write_text("{}")
    monkeypatch.setattr(rp, "archive", lambda *_: pytest.fail("Opened answers"))
    with pytest.raises(ValueError, match="freeze"):
        scorer.evaluate(frozen, out)
    (frozen / "frozen.json").write_bytes((VALIDATION / "rulepilot-frozen.json").read_bytes())
    seen = []

    def check(root, slug, expected):
        seen.append(slug)
        if slug == "recording-14":
            raise ValueError("Invalid final run")
        return []

    monkeypatch.setattr(scorer, "_observations", check)
    with pytest.raises(ValueError, match="final run"):
        scorer.evaluate(frozen, out)
    assert len(seen) == 14 and not out.exists()


def test_unexpected_input_cannot_open_or_publish(tmp_path):
    path, out = tmp_path / "file.zip", tmp_path / "out"
    with ZipFile(path, "w") as bundle:
        bundle.writestr("example", b"12345")
    with ZipFile(path) as bundle:
        with pytest.raises(ValueError, match="oversized"):
            rp.member(bundle, "example", 4)
    assert main(["rulepilot", "--archive", str(path), "--out", str(out)]) == 1
    assert not out.exists()


def test_external_replay_when_cached(tmp_path):
    path = ROOT / "cases/source-cache" / rp.PLAN["sha256"]
    if not path.exists():
        pytest.skip("RulePilot archive is optional")
    frozen, out = tmp_path / "study", tmp_path / "scored"
    report = rp.freeze(frozen, path)
    assert report == read(VALIDATION / "rulepilot-frozen.json")
    assert main(["rulepilot-score", "--archive", str(path), "--frozen", str(frozen),
                 "--out", str(out)]) == 0
    actual = read(out / "results.json")
    assert actual == read(VALIDATION / "rulepilot-results.json")
    assert fingerprint(read(out / "links.json")) == actual["audit_sha256"]
    matrix = (out / "matrix.md").read_text(encoding="utf-8")
    assert matrix.count("](recording-") == 51
    for row in read(out / "links.json"):
        if "finding" in row:
            report = out / (row["slug"] + ".md")
            assert f"({report.name}#{row['finding']})" in matrix
            assert f'id="{row["finding"]}"' in report.read_text(encoding="utf-8")
    assert actual["totals"]["unique"] == sum(actual["totals"][k] for k in scorer._STATES)
    with pytest.raises(ValueError, match="fresh"):
        scorer.evaluate(frozen, out, path)
