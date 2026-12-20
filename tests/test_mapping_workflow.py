"""Exercise the mapping contract using synthetic codes with no real technique claims."""

import json
from pathlib import Path

import pytest

from revenant.cli import main
from revenant.pipeline import MANIFEST, digest, fingerprint, read, reconstruct, verify
from revenant.review import review
from revenant.scoring import latest, score

ROOT = Path(__file__).resolve().parents[1]
CASE = ROOT / "fixtures/demo/manifest.json"
TRUTH = ROOT / "validation/demo/actions.csv"


def rules(code="T0000"):
    return {"version": "mapping-1", "rules": [
        {"id": "example-only", "action": "document_open", "rule_version": "1.0",
         "object": "Forecast.xlsx", "observations": [{"source": "windows", "kind": "document_open"}],
         "technique": code, "rationale": "Synthetic <example> for a test."}]}


def test_score_independently_against_matching_and_disagreeing_labels(tmp_path):
    mapping, truth, out = tmp_path / "map.json", tmp_path / "key.csv", tmp_path / "experiment"
    mapping.write_text(json.dumps(rules()))
    truth.write_text(TRUTH.read_text().replace("09:12:08Z,", "09:12:08Z,T0000"))
    assert main(["experiment", "--mapping", str(mapping), "--case", str(CASE),
                 "--out", str(out), "--truth", str(truth)]) == 0
    full = out / "full"
    meta = verify(full)
    assert meta["config"]["mapping"] == rules()
    assert meta["config"]["mapping_sha256"] == fingerprint(rules())
    assert latest(full, meta)["technique_coverage"] == 1
    reduced = list(out.glob("without-*"))
    assert len(reduced) == 4
    for folder in reduced:
        assert verify(folder)["config"]["mapping_sha256"] == fingerprint(rules())
    assert not any(f.get("technique") for f in read(out / "without-windows/findings.json"))
    review(full, out / "report.md", truth=truth)
    text = (out / "report.md").read_text(encoding="utf-8")
    for expected in ("| T0000 | A02 | Supported | [f-", "Synthetic &lt;example&gt;", fingerprint(rules())):
        assert expected in text
    truth.write_text(truth.read_text().replace("T0000", "T0001"))
    result = score(full, truth, reduced)
    assert result["technique_coverage"] == 0 and result["unsupported_techniques"] == ["T0001"]
    assert result["matched"] == 5 and verify(full) == meta
    assert score(full, TRUTH)["technique_coverage"] is None
    other = tmp_path / "other"
    reconstruct(CASE, other, ["disk"], launch_rule="intent-1", mapping=rules("T0001"))
    with pytest.raises(ValueError, match="same case and rules"):
        score(full, truth, [other])


def test_recheck_uses_frozen_citations_even_when_checksums_are_rewritten(tmp_path):
    folder, mapping = tmp_path / "run", tmp_path / "mapping.json"
    mapping.write_text(json.dumps(rules()))
    assert main(["run", "--case", str(CASE), "--out", str(folder), "--mapping", str(mapping)]) == 0
    meta = verify(folder)
    path = folder / "findings.json"
    findings = read(path)
    annotated, = [f for f in findings if "technique" in f]
    annotated["technique"] = "T0001"
    path.write_text(json.dumps(findings))
    meta["outputs"][path.name] = digest(path)
    del meta["manifest_sha256"]
    meta["manifest_sha256"] = fingerprint(meta)
    (folder / MANIFEST).write_text(json.dumps(meta))
    with pytest.raises(ValueError, match="Analyst attributions"):
        verify(folder)


@pytest.mark.parametrize("field", ["technique", "technique_rule", "technique_rationale"])
def test_unmapped_run_rejects_attribution_even_with_consistent_checksums(tmp_path, field):
    folder = tmp_path / "run"
    meta = reconstruct(CASE, folder)
    path = folder / "findings.json"
    findings = read(path)
    findings[0][field] = "T0000"
    path.write_text(json.dumps(findings))
    meta["outputs"][path.name] = digest(path)
    del meta["manifest_sha256"]
    meta["manifest_sha256"] = fingerprint(meta)
    (folder / MANIFEST).write_text(json.dumps(meta))
    with pytest.raises(ValueError, match="require a frozen mapping"):
        score(folder, TRUTH)
    assert not (folder / "evaluations").exists()


def test_reject_mapping_alias_before_parsing_any_diary(tmp_path, capsys):
    out = tmp_path / "bad"
    subfolder = tmp_path / "subfolder"
    subfolder.mkdir()
    source = tmp_path / "key.csv"
    source.write_bytes(TRUTH.read_bytes())
    alias = subfolder / ".." / source.name
    for mapping in (CASE, source, alias):
        assert main(["experiment", "--case", str(CASE), "--truth", str(source),
                     "--mapping", str(mapping), "--out", str(out)]) == 1
        assert "separate files" in capsys.readouterr().err
        assert not out.exists()
