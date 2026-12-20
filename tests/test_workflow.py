"""Public interface and acceptance tests shared by the CLI and local dashboard."""
import asyncio
import csv
import hashlib
import io
import json
from pathlib import Path
import shutil

import httpx
import pytest

from revenant.api import create_app
from revenant.cli import main
from revenant.pipeline import digest, read, verify

ROOT = Path(__file__).resolve().parents[1]
CASE = ROOT / "fixtures/demo/manifest.json"
TRUTH = ROOT / "validation/demo/actions.csv"


def test_cli_experiment(tmp_path, capsys):
    out = tmp_path / "study"
    assert main(["experiment", "--case", str(CASE), "--out", str(out), "--truth", str(TRUTH)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["same_second"] == result["total"] == 5
    assert len(result["comparisons"]) == 4
    assert verify(out / "full")["config"]["launch_rules"] == "intent-1"
    report = tmp_path / "review.md"
    assert main(["review", "--run", str(out / "full"), "--out", str(report)]) == 0
    assert json.loads(capsys.readouterr().out)["scored"]
    assert "100.00%" in report.read_text(encoding="utf-8")
    assert "file_save (Forecast.xlsx)" in (out / "comparison.md").read_text(encoding="utf-8")
    for source in ("windows", "disk", "memory", "network"):
        assert verify(out / f"without-{source}")["omitted"] == [source]
    assert main(["verify", "--run", str(out / "full")]) == 0
    assert main(["run", "--case", str(CASE), "--out", str(out / "full")]) == 1
    assert "already exists" in capsys.readouterr().err


def test_explicit_legacy_rule(tmp_path):
    out = tmp_path / "legacy"
    assert main(["run", "--case", str(CASE), "--out", str(out), "--launch-rule", "launch-1"]) == 0
    assert verify(out)["config"]["launch_rules"] == "launch-1"


def test_demo_expected_hashes(tmp_path):
    run = tmp_path / "r"
    assert main(["run", "--case", str(CASE), "--out", str(run)]) == 0
    for name, expected in read(CASE.parent / "expected.json").items():
        assert digest(run / name) == expected


@pytest.fixture
def app_case(tmp_path):
    folder = shutil.copytree(CASE.parent, tmp_path / "case")
    manifest = folder / "manifest.json"
    data = read(manifest)
    item = data["evidence"][0]
    path = folder / item["path"]
    with path.open("ab") as f:
        for i in range(50):
            f.write(json.dumps({"kind": "test", "object": f"Example {i}",
                                "timestamp": "2026-11-12T09:12:01Z"}).encode() + b"\n")
    item.update(size_bytes=path.stat().st_size, sha256=hashlib.sha256(path.read_bytes()).hexdigest())
    manifest.write_text(json.dumps(data), encoding="utf-8")
    run = tmp_path / "baseline"
    assert main(["run", "--case", str(manifest), "--out", str(run)]) == 0
    return create_app(run), run


def test_rejected_rows_are_paginated_and_explain_the_input_error(tmp_path):
    folder = shutil.copytree(CASE.parent, tmp_path / "case")
    manifest = folder / "manifest.json"
    data = read(manifest)
    item = data["evidence"][0]
    path = folder / item["path"]
    with path.open("ab") as f:
        f.write(b'{}\n' * 26)
    item.update(size_bytes=path.stat().st_size, sha256=digest(path))
    manifest.write_text(json.dumps(data), encoding="utf-8")
    run = tmp_path / "run"
    assert main(["run", "--case", str(manifest), "--out", str(run)]) == 0
    app = create_app(run)

    async def check():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
            page = (await c.get("/api/rejections")).json()
            end = (await c.get("/api/rejections?offset=25")).json()
            assert page["total"] == end["total"] == 26
            assert len(page["items"]) == 25 and len(end["items"]) == 1
            rows = page["items"] + end["items"]
            assert len({r["locator"] for r in rows}) == 26
            assert all(r["reason"] and r["evidence_id"] == item["evidence_id"] for r in rows)
            assert (await c.get("/api/rejections?offset=26")).json()["items"] == []
            assert (await c.get("/api/rejections?limit=501")).status_code == 422
            assert (await c.get("/api/rejections?case=unavailable")).status_code == 404

    asyncio.run(check())


def test_a5_pagination_citations_and_export(app_case, tmp_path):
    app, run = app_case
    selection = {"host": "WS01", "start": "2026-11-12T09:12:00Z", "end": "2026-11-12T09:12:55Z"}

    async def check():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as c:
            case = (await c.get("/api/case")).json()
            assert case["evaluation"] is None
            save = next(f for f in case["findings"] if f["action"] == "file_save")
            assert {case["citation_sources"][i] for i in save["event_ids"]} == {"disk","windows","network"}
            first = (await c.get("/api/events", params=selection)).json()
            assert first["total"] > 50 and len(first["items"]) == 25
            for event_id in save["event_ids"]:
                assert (await c.get(f"/api/events/{event_id}")).json()["event_id"] == event_id
            assert (await c.get("/api/events", params=selection)).json() == first
            merged = []
            for offset in range(0, first["total"], 25):
                page = (await c.get("/api/events", params={**selection, "offset": offset})).json()
                merged.extend(e["event_id"] for e in page["items"])
            response = await c.get("/api/export.csv", params=selection)
            assert [r["event_id"] for r in csv.DictReader(io.StringIO(response.text))] == merged
            output = tmp_path / "selection.csv"
            flags = [value for k, v in selection.items() for value in ("--" + k, v)]
            assert main(["export", "--run", str(run), "--out", str(output), *flags]) == 0
            assert response.content == output.read_bytes()
            assert (await c.get("/api/events", params={"q": "forecast", "source": "disk",
                                                       "assessment": "corroborated"})).json()["total"] == 2
            assert (await c.get("/api/events/missing")).status_code == 404
            assert (await c.get("/api/events?start=invalid")).status_code == 422
            assert (await c.get("/api/events?limit=-1")).status_code == 422
            assert (await c.post("/api/case")).status_code == 405
            assert main(["score", "--run", str(run), "--truth", str(TRUTH)]) == 0
            assert (await c.get("/api/case")).json()["evaluation"]["matched"] == 5

    asyncio.run(check())
