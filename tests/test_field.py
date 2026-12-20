"""Synthetic stand-ins exercise offline field intake. They provide no field accuracy estimate."""

import json
from pathlib import Path

import pytest

from revenant import field
from revenant.cli import main
from revenant.pipeline import digest, read, verify


@pytest.fixture
def sample(tmp_path):
    case, truth = tmp_path / "manifest.json", tmp_path / "diary.csv"
    truth.write_text("action_id,action,host,peer,object,utc,technique\n"
                     "save,file_save,DESK,SHARE,sample.txt,2026-04-06T08:00:03Z,T0000\n", encoding="utf-8")
    items = []
    for name, host, peer, kind, second in (("windows", "DESK", "SHARE", "save_request", 1),
                                            ("disk", "SHARE", "DESK", "file_write", 4)):
        path = tmp_path / f"{name}.jsonl"
        row = {"kind": kind, "object": "sample.txt", "details": {"peer": peer},
               "timestamp": f"2026-04-06T08:00:0{second}Z"}
        path.write_text(json.dumps(row) + "\n", encoding="utf-8")
        items.append({"evidence_id": name, "host": host, "source": name, "path": path.name,
                      "sha256": digest(path), "size_bytes": path.stat().st_size,
                      "collected_at": "2026-04-06T08:10:00Z", "collector": "TEST-EXPORT",
                      "clock_offset_ms": -1000 if name == "disk" else 0,
                      "collection_window": {"start": "2026-04-06T08:09:00Z", "end": "2026-04-06T08:10:00Z"}})
    manifest = {
        "case_id": "TEST-ONLY", "title": "Synthetic test stand-in", "kind": "local",
        "distinct_hosts": True, "evidence_mode": "observed",
        "hosts": {"client": {"alias": "DESK", "time_zone": "+05:30"},
                  "server": {"alias": "SHARE", "time_zone": "UTC"}},
        "diary": {"recorder": "TEST-DIARY", "independent": True, "sha256": digest(truth)},
        "evidence": items, "unavailable": [{"host": "DESK", "source": "memory", "reason": "No snapshot"}],
    }
    case.write_text(json.dumps(manifest), encoding="utf-8")
    return case, truth, tmp_path / "study"


def test_offline_field_command(sample, capsys):
    case, truth, out = sample
    assert main(["field-study", "--case", str(case), "--truth", str(truth), "--out", str(out)]) == 0
    results = read(out / "results.json")
    assert json.loads(capsys.readouterr().out) == {k: results[k]["metrics"] for k in ("field", "control")}
    assert results["field"]["metrics"]["technique_coverage"] == 0
    assert results["control"]["metrics"]["technique_coverage"] is None


def test_sealed_diaries_two_populations_and_mapping_scope(sample, monkeypatch):
    case, truth, out = sample
    opened = set()
    original = Path.open

    def guarded(path, *args, **kwargs):
        if path in (truth, field.CONTROL_TRUTH):
            if not opened:
                frozen = list(out.parent.rglob("run-manifest.json"))
                assert len(frozen) == 8
                assert {verify(p.parent)["kind"] for p in frozen} == {"local", "synthetic"}
            opened.add(path)
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", guarded)
    mapping = {"version": "mapping-1", "rules": [{
        "id": "test", "action": "file_save", "rule_version": "1.0", "object": "sample.txt",
        "observations": [{"source": "windows", "kind": "save_request"}, {"source": "disk", "kind": "file_write"}],
        "technique": "T0000", "rationale": "Synthetic test only.",
    }]}
    result = field.build(case, truth, out, mapping=mapping)
    assert opened == {truth, field.CONTROL_TRUTH}
    assert result == read(out / "results.json") and "overall" not in result
    observed, control = result["field"], result["control"]
    assert observed["metrics"]["total"] == observed["metrics"]["same_second"] == 1
    assert observed["metrics"]["technique_coverage"] == 1 and observed["audit"]["citations"] == 2
    assert control["metrics"]["total"] == 5 and control["metrics"]["technique_coverage"] is None
    assert len(observed["comparisons"]) == 2 and len(control["comparisons"]) == 4
    omission = next(row for row in observed["comparisons"] if row["omitted"] == "disk")
    assert omission["lost_actions"] == ["save"] and omission["unresolved"] == 1
    assert "No snapshot" in (out / "comparison.md").read_text(encoding="utf-8")
    assert "Independent score check" in (out / "field/review.md").read_text(encoding="utf-8")
    for folder in ("field", "control"):
        for path in (out / folder).glob("*/run-manifest.json"):
            assert ("mapping" in read(path)["config"]) == (folder == "field")
    with pytest.raises(ValueError, match="fresh"):
        field.build(case, truth, out)


@pytest.mark.parametrize("change", [
    lambda doc: doc.update(kind="synthetic"),
    lambda doc: doc.update(kind="lab"),
    lambda doc: doc.pop("kind"),
    lambda doc: doc.pop("evidence_mode"),
    lambda doc: doc.update(distinct_hosts=False),
    lambda doc: doc["hosts"]["client"].update(alias="share"),
    lambda doc: doc["hosts"]["client"].update(alias="localhost"),
    lambda doc: doc["hosts"]["server"].update(alias="127.0.0.1"),
    lambda doc: doc["hosts"]["server"].update(time_zone="+14:59"),
    lambda doc: doc["diary"].update(independent=False),
    lambda doc: doc["diary"].update(recorder="TEST-EXPORT"),
    lambda doc: doc["diary"].update(sha256=doc["evidence"][0]["sha256"]),
    lambda doc: doc["evidence"][0].update(path="diary.csv"),
    lambda doc: doc["evidence"][0].pop("clock_offset_ms"),
    lambda doc: doc["evidence"][1].pop("collection_window"),
    lambda doc: doc["evidence"][1].update(sha256=doc["evidence"][0]["sha256"]),
    lambda doc: doc["evidence"][1].update(sha256=read(field.CONTROL)["evidence"][0]["sha256"]),
    lambda doc: doc["unavailable"][0].update(host="THIRD"),
])
def test_invalid_declarations_stop_before_reconstruction(sample, change, monkeypatch):
    case, truth, out = sample
    doc = read(case)
    change(doc)
    case.write_text(json.dumps(doc), encoding="utf-8")
    monkeypatch.setattr(field, "reconstruct", lambda *_a, **_kw: pytest.fail("premature reconstruction"))
    with pytest.raises(ValueError):
        field.build(case, truth, out)
    assert not out.exists()


@pytest.mark.parametrize("failure", ["digest", "direction", "missing_disk"])
def test_failed_study_is_not_published(sample, failure):
    case, truth, out = sample
    doc = read(case)
    if failure == "digest":
        doc["diary"]["sha256"] = "0" * 64
    elif failure == "direction":
        truth.write_bytes(truth.read_bytes().replace(b"DESK,SHARE", b"SHARE,DESK"))
        doc["diary"]["sha256"] = digest(truth)
    else:
        doc["evidence"].pop()
    case.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(ValueError, match="diary SHA-256|file_save reference|server disk"):
        field.build(case, truth, out)
    assert not out.exists() and not list(out.parent.glob(".field-*"))
