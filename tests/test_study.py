"""Exercise the complete benchmark even in a clean checkout with no network."""

import asyncio
from hashlib import sha256
from pathlib import Path

import httpx
import pytest

from revenant import datasets, study
from revenant.api import create_app
from revenant.cli import main
from revenant.datasets import westminster
from revenant.pipeline import digest, read, verify
from revenant.store import query

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / "cases" / "source-cache"


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    monkeypatch.setattr(datasets, "urlopen", lambda *_a, **_kw: pytest.fail("Unexpected HTTP request"))


@pytest.fixture
def two_sessions(tmp_path, monkeypatch):
    # A pair of tiny original test exports. The second diary deliberately disagrees.
    cache, out = tmp_path / "data", tmp_path / "out"
    cache.mkdir()
    for i, slug in enumerate(("s4-r1", "s4-r2"), 1):
        day = f"2026-08-0{i}"
        data = {
            "security": 'EventId,Channel,Provider,TimeCreated,EventRecordId,Payload\n'
            f'4688,Security,Microsoft-Windows-Security-Auditing,{day} 12:00:00.1234567,1,'
            '"{""EventData"":{""Data"":[{""@Name"":""NewProcessName"",""#text"":""HelloWorld.exe""},'
            '{""@Name"":""NewProcessId"",""#text"":""0x01""},'
            '{""@Name"":""ParentProcessName"",""#text"":""explorer.exe""}]}}"\n',
            "prefetch": f"RunTime,ExecutableName\n{day} 12:00:00,HELLOWORLD.EXE\n",
            "logger": ("Action,Phase,UTC,Note\n"
                       f"A04,start,{day}T12:00:0{i-1}Z,open\nA04,end,{day}T12:00:04Z,stop\n"),
        }
        for key, text in data.items():
            raw = text.encode()
            file = cache / sha256(raw).hexdigest()
            file.write_bytes(raw)
            monkeypatch.setitem(westminster.PINS[slug][key], "sha256", file.name)
    opened = []
    original = westminster.acquire

    def acquire(ref, cache, download):
        if ref["url"].endswith("ground_truth.csv"):
            manifests = list(tmp_path.glob(".benchmark-*/library/*/*/run-manifest.json"))
            assert len(manifests) == 6
            assert all(verify(path.parent)["manifest_sha256"] for path in manifests)
            opened.append(ref["url"])
        else:
            assert not opened, "Evidence projected after opening the diary"
        return original(ref, cache, download)

    monkeypatch.setattr(westminster, "acquire", acquire)
    assert main(["benchmark", "--out", str(out), "--cache", str(cache),
                 "--session", "s4-r1", "--session", "s4-r2"]) == 0
    assert len(opened) == 2
    return out


def test_scores_freeze_before_labels_and_api_keeps_session_identity(two_sessions):
    report = read(two_sessions / "benchmark.json")
    assert report["timing"] == "interval"
    assert report["overall"] == {
        "total": 2, "matched": 1, "predicted": 2, "false_positives": 1, "missed": 1, "unresolved": 0,
        "same_second": None, "recovery": None, "precision": 0.5, "recall": 0.5, "f1": 0.5,
    }
    app = create_app(library=two_sessions)

    async def check():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            assert (await client.get("/api/benchmark")).json() == report
            assert (await client.get("/api/benchmark?case=memory")).status_code == 404
            first = (await client.get("/api/case?case=s4-r1")).json()
            second = (await client.get("/api/case?case=s4-r2")).json()
            assert first["benchmark"] == second["benchmark"] == report
            assert first["evaluation"]["matched"] == 1 and second["evaluation"]["matched"] == 0
            assert first["evaluation"]["same_second"] is None
            assert first["findings"][0]["assessment"] == "corroborated"
            assert set(first["citation_sources"].values()) == {"windows", "disk"}
            assert not first["channel_check"]
            assert not any("ground_truth.csv" in item["url"] for item in first["provenance"])

    asyncio.run(check())


@pytest.mark.parametrize("target", ["benchmark.json", "s4-r1/actions.csv", "s4-r2/without-disk/findings.json"])
def test_library_rejects_modified_benchmark_artifacts(two_sessions, target):
    (two_sessions / target).write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match="mismatch"):
        create_app(library=two_sessions)


def test_no_partial_publication_or_replacement(tmp_path):
    out = tmp_path / "new"
    with pytest.raises(ValueError, match="distinct"):
        study.build(out, CACHE, ["s2", "s2"])
    with pytest.raises(ValueError, match="missing"):
        study.build(out, tmp_path / "empty")
    assert not out.exists() and not list(tmp_path.glob(".benchmark-*"))
    out.mkdir()
    with pytest.raises(ValueError, match="fresh"):
        study.build(out, CACHE)


@pytest.mark.skipif(not all((CACHE / item["sha256"]).is_file() for group in westminster.PINS.values()
                            for item in group.values()), reason="Westminster cache unavailable")
def test_pinned_rebuild_checks_all_21_reconstructions(tmp_path):
    expected = read(ROOT / "validation/westminster/expected.json")
    root = tmp_path / "rebuild"
    report = study.build(root, CACHE)
    assert report["overall"] == expected["overall"]
    catalog = read(root / "catalog.json")
    for slug in catalog["cases"]:
        summary = catalog["summaries"][slug]
        summary.pop("evaluation_sha256")  # Includes the unique evaluation time and run ID.
        for name in ("run", "without-disk", "without-windows"):
            path = root / slug / name
            meta = verify(path)
            events = {row["event_id"] for row in query(path)["items"]}
            assert len(events) == meta["event_count"]
            for finding in read(path / "findings.json"):
                assert finding["event_ids"] and set(finding["event_ids"] + finding["conflicts"]) <= events
            if name != "run":
                summary[name.replace("-", "_") + "_sha256"] = digest(path / "findings.json")
    assert {**catalog, "overall": report["overall"]} == expected
    create_app(library=root)
