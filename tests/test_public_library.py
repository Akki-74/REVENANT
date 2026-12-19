"""The public library stays offline, publishes atomically, and isolates cases."""

import asyncio
import csv
from hashlib import sha256
from io import BytesIO, StringIO
import json
from pathlib import Path
import shutil

import httpx
import pytest

from revenant import datasets
from revenant.api import create_app
from revenant.datasets import disk, memory, network, windows
from revenant.pipeline import read, verify
from revenant.scoring import latest, score


ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / "cases" / "source-cache"
PINNED = [CACHE / source["sha256"] for module in (windows, disk, network, memory)
          for source in module.SOURCES.values()]


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def unexpected_request(*args, **kwargs):
        pytest.fail("An offline import attempted a download")

    monkeypatch.setattr(datasets, "urlopen", unexpected_request)


def test_offline_cache_requires_exact_registered_bytes(tmp_path):
    source = memory.SOURCES["pslist"]
    with pytest.raises(ValueError, match="Source missing"):
        datasets.acquire(source, tmp_path, download=False)
    path = tmp_path / source["sha256"]
    path.write_bytes(b"changed")
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        datasets.acquire(source, tmp_path, download=False)
    assert path.read_bytes() == b"changed"


@pytest.mark.parametrize("response_url,body,error", [
    ("https://example.invalid/data", b"expected", None),
    ("https://example.invalid/data", b"changed", "SHA-256 mismatch"),
    ("http://example.invalid/data", b"expected", "HTTPS"),
])
def test_explicit_download_only_caches_verified_bytes(tmp_path, monkeypatch, response_url, body, error):
    reference = {"title": "Sample", "url": "https://example.invalid/data",
                 "sha256": sha256(b"expected").hexdigest()}
    path = tmp_path / reference["sha256"]
    calls = []

    def download(url, timeout):
        calls.append(url)
        assert timeout > 0
        response = BytesIO(body)
        response.geturl = lambda: response_url
        return response

    monkeypatch.setattr(datasets, "urlopen", download)
    if error:
        with pytest.raises(ValueError, match=error):
            datasets.acquire(reference, tmp_path, download=True)
        assert not path.exists()
    else:
        assert datasets.acquire(reference, tmp_path, download=True) == path.read_bytes() == body
        assert datasets.acquire(reference, tmp_path, download=True) == body
        assert datasets.acquire(reference, tmp_path, download=False) == body
    assert calls == [reference["url"]]


@pytest.fixture
def sample_cache(tmp_path, monkeypatch):
    """Exercise the registry and API even on a clean checkout with no downloads."""
    cache = tmp_path / "cache"
    cache.mkdir()
    for module, action, host in ((windows, "process_start", "PC01"),
                                 (memory, "process_snapshot", "PC02")):
        row = {
            "host": host, "source": module.SLUG, "kind": action, "object": "Example.exe",
            "timestamp": "2026-10-01T12:00:01Z", "details": {
                "input_key": "test", "source_locator": "record:1", "pid": 42,
            },
        }
        data = json.dumps([row]).encode()
        source = {"title": module.SLUG, "url": "https://example.invalid/test.json",
                  "description": "Generated for tests", "sha256": sha256(data).hexdigest()}
        (cache / source["sha256"]).write_bytes(data)
        monkeypatch.setattr(module, "SOURCES", {"test": source})
        monkeypatch.setattr(module, "project", lambda inputs: json.loads(inputs["test"]))
    monkeypatch.setattr(windows, "cross_check", lambda inputs, rows: windows.compare(rows, []))
    return cache


def test_failure_in_second_case_discards_the_whole_staged_library(tmp_path, sample_cache, monkeypatch):
    library = tmp_path / "public"

    def fail_projection(inputs):
        assert len(list(tmp_path.glob(".import-*/library/windows/run/run-manifest.json"))) == 1
        assert not library.exists()
        raise ValueError("Second projection interrupted")

    monkeypatch.setattr(memory, "project", fail_projection)
    with pytest.raises(ValueError, match="Second projection interrupted"):
        datasets.build_library(library, sample_cache, names=["windows", "memory"])
    assert list(tmp_path.iterdir()) == [sample_cache]


@pytest.fixture
def library(tmp_path, sample_cache):
    folder = tmp_path / "public"
    datasets.build_library(folder, sample_cache, names=["windows", "memory"])
    return folder


@pytest.fixture
def evaluated(library, tmp_path):
    key = tmp_path / "key.csv"
    key.write_text("action_id,action,host,peer,object,utc\n"
                   "a,process_start,PC01,,Example.exe,2026-10-01T12:00:01Z\n", encoding="utf-8")
    return score(library / "windows/run", key)


def test_library_selection_scopes_every_case_route(library, evaluated):
    app = create_app(library=library)

    async def exercise():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                     base_url="http://test") as client:
            assert (await client.get("/api/cases")).json()["active"] == "windows"
            for slug, other in (("windows", "memory"), ("memory", "windows")):
                selection = {"case": slug}
                run = library / slug / "run"
                catalog = (await client.get("/api/cases", params=selection)).json()
                assert catalog["active"] == slug
                assert [c["slug"] for c in catalog["cases"]] == ["windows", "memory"]
                meta = (await client.get("/api/case", params=selection)).json()
                assert meta["case_id"] == "PUBLIC-" + slug.upper()
                assert meta["evaluation"] == (evaluated if slug == "windows" else None)
                channel = await client.get("/api/channel-check", params=selection)
                if slug == "windows":
                    assert channel.json()["summary"] == meta["channel_check"]
                    assert channel.json()["manifest_sha256"] == meta["manifest_sha256"]
                else:
                    assert channel.status_code == 404
                    assert meta["channel_check"] is None

                events = (await client.get("/api/events", params=selection)).json()
                assert events["total"] == 1
                [event] = events["items"]
                assert event["source"] == slug
                url = "/api/events/" + event["event_id"]
                assert (await client.get(url, params=selection)).json() == event
                assert (await client.get(url, params={"case": other})).status_code == 404
                findings = (await client.get("/api/findings", params=selection)).json()
                assert findings == meta["findings"] == read(run / "findings.json")
                assert all(f["event_ids"] == [event["event_id"]] for f in findings)
                export = await client.get("/api/export.csv", params=selection)
                assert export.content == (run / "timeline.csv").read_bytes()
                filtered = await client.get("/api/export.csv", params={**selection, "source": other})
                assert not list(csv.DictReader(StringIO(filtered.text)))

            # An explicit choice cannot change another request's default case.
            assert (await client.get("/api/case")).json()["case_id"] == "PUBLIC-WINDOWS"
            for endpoint in ("cases", "case", "events", "findings", "export.csv", "channel-check"):
                assert (await client.get("/api/" + endpoint, params={"case": "disk"})).status_code == 404

    asyncio.run(exercise())


def test_evaluation_cannot_be_transferred_to_another_run(library, evaluated):
    source = library / "windows/run"
    destination = library / "memory/run"
    shutil.copytree(source / "evaluations", destination / "evaluations")
    with pytest.raises(ValueError, match="Evaluation"):
        latest(destination, verify(destination))
    assert latest(source, verify(source)) == evaluated


def test_channel_result_cannot_be_transferred_to_another_run(library):
    source = library / "windows/run/channel-check.json"
    destination = library / "memory/run"
    shutil.copyfile(source, destination / source.name)
    with pytest.raises(ValueError, match="Channel comparison"):
        verify(destination)
    with pytest.raises(ValueError, match="Channel comparison"):
        create_app(library=library)


def test_modified_channel_report_blocks_library_startup(library):
    path = library / "windows/run/channel-check.json"
    check = read(path)
    check["summary"]["matched"] += 1
    path.write_text(json.dumps(check), encoding="utf-8")
    with pytest.raises(ValueError, match="Channel comparison"):
        create_app(library=library)


def test_catalog_rejects_wrong_case_digest(library):
    path = library / "catalog.json"
    catalog = read(path)
    catalog["summaries"]["memory"]["timeline_sha256"] = catalog["summaries"]["windows"]["timeline_sha256"]
    path.write_text(json.dumps(catalog), encoding="utf-8")
    with pytest.raises(ValueError, match="does not match"):
        create_app(library=library)


@pytest.mark.skipif(not all(f.is_file() for f in PINNED), reason="Full offline cache unavailable")
def test_rebuild_pinned_library_matches_published_results(tmp_path):
    expected = read(ROOT / "validation" / "public" / "expected.json")
    library = tmp_path / "public"
    result = datasets.build_library(library, CACHE, download=False)
    assert result == read(library / "catalog.json") == expected
    for slug in expected["cases"]:
        run = library / slug / "run"
        meta = verify(run)
        assert meta["case_id"] == "PUBLIC-" + slug.upper()
        assert latest(run, meta) is None
        assert meta["outputs"]["timeline.csv"] == expected["summaries"][slug]["timeline_sha256"]
        assert meta["outputs"]["findings.json"] == expected["summaries"][slug]["findings_sha256"]
