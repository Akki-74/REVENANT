"""Paired launch runs must be frozen on the same data before scoring."""
import pytest

from revenant import study
from revenant.api import create_app
from revenant.datasets import westminster
from revenant.pipeline import verify


def test_pair_refuses_changed_source_or_partial_population(tmp_path, monkeypatch):
    monkeypatch.setattr(westminster, "acquire", lambda *_: pytest.fail("opened data"))
    for options in ({"sessions": ["s1"]}, {"holdout": True}):
        with pytest.raises(ValueError, match="requires all"):
            study.build(tmp_path / "bad", tmp_path, paired=True, **options)
    monkeypatch.setitem(westminster.PAIRED_PINS["s1"]["security"], "sha256", "0" * 64)
    with pytest.raises(ValueError, match="registry"):
        study.build(tmp_path / "bad", tmp_path, paired=True)


def test_empty_export_and_label_barrier(tmp_path, monkeypatch):
    out = tmp_path / "paired"
    opened = []
    def acquire(ref, *_):
        slug = next(s for s in westminster.PAIRED if f"scenario_{s[1]}/" in ref["url"])
        day = "2026-08-0" + slug[1]
        if ref["url"].endswith("ground_truth.csv"):
            manifests = list(tmp_path.rglob("run-manifest.json"))
            assert len(manifests) == 18
            assert {verify(p.parent)["config"]["launch_rules"] for p in manifests} == {"intent-1", "launch-1"}
            opened.append(slug)
            return ("Action,Phase,UTC,Note\n" + "".join(
                f"{task},start,{day}T00:00:00Z,begin\n{task},end,{day}T00:01:00Z,done\n"
                for task in westminster.PAIRED_TASKS[slug])).encode()
        assert not opened
        image = westminster.PAIRED_TASKS[slug]["A01"]
        if "prefetch" in ref["url"]:
            row = f"{day} 00:00:02,{image}\n" if slug == "s1" else ""
            return ("RunTime,ExecutableName\n" + row).encode()
        return ("EventId,Channel,Provider,TimeCreated,EventRecordId,Payload\n"
                f'4688,Security,Microsoft-Windows-Security-Auditing,{day} 00:00:02,123,'
                '"{""EventData"":{""Data"":[{""@Name"":""NewProcessName"",""#text"":""'
                + image + '""},{""@Name"":""NewProcessId"",""#text"":""0x1""},'
                '{""@Name"":""ParentProcessName"",""#text"":""explorer.exe""}]}}"\n').encode()

    monkeypatch.setattr(westminster, "acquire", acquire)
    result = study.build(out, tmp_path / "cache", paired=True)
    assert opened == ["s1", "s3", "s5"]
    assert result["overall"]["total"] == result["baseline"]["overall"]["total"] == 9
    assert all(r["case_count"] == 3 for r in result["ablations"])
    create_app(library=out)
    old = out / "s3" / "baseline" / "without-disk" / "findings.json"
    old.write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError, match="SHA-256"):
        create_app(library=out)


def test_pair_rejects_different_labels():
    base = dict(input_id="a", versions={}, outputs={"timeline.csv": "b"},
                config={"launch_rules": "launch-1", "clock_offsets_ms": {}})
    other = {**base, "config": {**base["config"], "launch_rules": "intent-1"}}
    with pytest.raises(ValueError, match="identical"):
        study._same_pair(other, base, {"truth_sha256": "x"}, {"truth_sha256": "y"})
