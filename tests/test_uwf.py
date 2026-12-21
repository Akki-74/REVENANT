"""Synthetic-only tests for the network abstention control."""

import pytest

from revenant.datasets import uwf
from revenant.pipeline import read, verify


HEADER = "uid,ts,src_ip_zeek,dest_ip_zeek,label_technique,label_tactic,private_note\n"


def row(uid="FlowOne", code="T0001", stamp="1.700000000123456E9", dst="192.0.2.22"):
    return f"{uid},{stamp},192.0.2.11,{dst},{code},private-tactic,private-content\n"


def csv(*rows):
    return (HEADER + "".join(rows)).encode()


def sources(monkeypatch, fixtures):
    def acquire(ref, cache, download):
        assert not download
        slug, = [s for s, (_, sha) in uwf.PINS.items() if ref["sha256"] == sha]
        assert ref["url"] == uwf.BASE + uwf.PINS[slug][0]
        return fixtures[slug]

    monkeypatch.setattr(uwf, "acquire", acquire)


def test_projection_is_independent_of_label_and_suppresses_raw_identity():
    projection = uwf.project(csv(row()))
    assert projection == uwf.project(csv(row(code="Duplicate")))
    [event] = next(iter(projection.values()))
    assert event["kind"] == "connection" and event["timestamp"] == "2023-11-14T22:13:20.123456Z"
    assert event["details"]["source_locator"] == "line:2"
    assert event["details"]["peer"] not in projection
    assert not any(token in str(projection) for token in ("T0001", "192.0.2.", "private-", "FlowOne"))


@pytest.mark.parametrize("blob", [
    b"", csv(), csv(row(uid="")), csv(row(uid="bad uid")), csv(row(dst="192.0.2.11")),
    csv(row(dst="private.invalid")), csv(row(stamp="NaN")), csv(row(stamp="9E999999999")),
    csv(row(stamp="1700000000.1234567")), csv(row() + "extra,fields\n"),
    csv(row()).replace(b"uid,", b"ts,", 1), csv(row()).replace(b"uid,", b"unknown,", 1),
    csv(row()) + b"\xff", csv('"unclosed'),
])
def test_projection_rejects_bad_input(blob):
    with pytest.raises(ValueError):
        uwf.project(blob)


def test_full_freeze_before_labels_overlap_and_multiple_tags(tmp_path, monkeypatch):
    sources(monkeypatch, {
        "p1": csv(row(), row("Two", "Duplicate")),
        "p2": csv(row(code="T0002.001"), row("Three", "T0003")),
        "p3": csv(row("Two", "T0004"), row("Three", "T0003"), row("Four", "unknown-label")),
    })
    opened = []
    original = uwf.labels

    def guarded(blob):
        if not opened:
            frozen = list(tmp_path.rglob("run-manifest.json"))
            assert len(frozen) == 3
            for path in frozen:
                verify(path.parent)
                for name in ("timeline.csv", "findings.json", "run-manifest.json", "summary.md"):
                    text = (path.parent / name).read_text(encoding="utf-8")
                    for token in ("T0001", "192.0.2.", "FlowOne", "private-", "unknown-label",
                                  "Initial_Access", "Exfiltration", "Defense_Evasion"):
                        assert token not in text
        opened.append(True)
        return original(blob)

    monkeypatch.setattr(uwf, "labels", guarded)
    out = tmp_path / "study"
    report = uwf.build(out, tmp_path)
    assert len(opened) == 3 and report == read(out / "results.json")
    stats = report["overall"]
    assert stats["rows"] == 7 and stats["unique_uids"] == 4 and stats["overlap_uids"] == 3
    assert stats["multi_label_uids"] == 1 and stats["positive_uids"] == 3
    assert stats["duplicate_rows"] == 1 and stats["unrecognized_rows"] == 1
    assert stats["positive_rows"] == 5 and stats["positive_pairs"] == stats["abstained_pairs"] == 4
    assert stats["confirmed_pairs"] == stats["ambiguous_pairs"] == stats["technique_coverage"] == 0
    assert set(stats["techniques"]) == {"T0001", "T0002.001", "T0003", "T0004"}
    assert report["pairwise_overlap"] == {"p1-p2": 1, "p1-p3": 1, "p2-p3": 1}
    for slug, entry in report["partitions"].items():
        assert entry["audit"]["citations"] == 2 * entry["rows"]
        assert not entry["audit"]["scored"]
        assert len((out / slug / "references.jsonl").read_text().splitlines()) == entry["rows"]
    with pytest.raises(ValueError, match="new UWF"):
        uwf.build(out, tmp_path)


def test_conflicting_telemetry_or_ambiguous_uid_never_receives_credit(tmp_path, monkeypatch):
    sources(monkeypatch, {
        "p1": csv(row()),
        "p2": csv(row(dst="192.0.2.44")),
        "p3": csv(row("Repeated"), row("Repeated")),
    })
    stats = uwf.build(tmp_path / "study", tmp_path)["overall"]
    assert stats["ambiguous_pairs"] == stats["ambiguous_uids"] == stats["positive_pairs"] == 2
    assert stats["confirmed_pairs"] == stats["abstained_pairs"] == 0


def test_no_positive_labels_is_unmeasured(tmp_path, monkeypatch):
    sources(monkeypatch, {slug: csv(row(slug, "Duplicate")) for slug in uwf.PINS})
    stats = uwf.build(tmp_path / "study", tmp_path)["overall"]
    assert stats["positive_pairs"] == 0 and stats["technique_coverage"] is None


def test_missing_label_column_never_publishes_a_partial_study(tmp_path, monkeypatch):
    sources(monkeypatch, {slug: csv(row()).replace(b"label_technique", b"other") for slug in uwf.PINS})
    out = tmp_path / "study"
    with pytest.raises(ValueError, match="header"):
        uwf.build(out, tmp_path)
    assert not out.exists()
