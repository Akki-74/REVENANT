"""Offline lab replay checks. These tests never collect fresh sessions."""

import asyncio
import csv
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path
import shutil

import httpx
import pytest

from revenant import lab, lab_capture, protocol
from revenant.api import create_app
from revenant.pipeline import digest, read, verify


PLAN = protocol.PLAN["lab"]


def test_replay_first_completed_capture_if_available(tmp_path, monkeypatch):
    project = Path(__file__).resolve().parents[1]
    capture = project / "cases/v04-first"
    expected = read(project / "validation/lab/first-capture.json")
    if not (capture / "capture.json").is_file() or digest(capture / "capture.json") != expected["capture_sha256"]:
        pytest.skip("First recorded lab capture is local to its collection machine")
    monkeypatch.setattr(lab, "collect", lambda *_a, **_kw: pytest.fail("Unexpected recapture"))
    root = tmp_path / "replay"
    report = lab.build(capture, root)
    catalog = read(root / "catalog.json")
    for slug, values in catalog["summaries"].items():
        values.pop("evaluation_sha256")
        for variant in ("without-disk", "without-network"):
            values[variant + "_sha256"] = digest(root / slug / variant / "findings.json")
    assert {**catalog, "report": report, "capture_sha256": digest(capture / "capture.json")} == expected
    create_app(library=root)


def _fixture_collect(directory, slug, **settings):
    """Deliberately cross a UTC second for every delayed acknowledgement."""
    assert settings == PLAN[slug]
    network, disk, labels = [], [], []
    size = settings["size"]
    start = datetime(2026, 1, 1 + list(PLAN).index(slug), 12, 0, 0, 900000, timezone.utc)

    def stamp(instant):
        return instant.isoformat(timespec="microseconds").replace("+00:00", "Z")

    schedule = lab_capture._schedule(settings["seed"], settings["gap_ms"])
    for i, (write, _) in enumerate(schedule):
        token = sha256(f"fixture/{slug}/{i}".encode()).digest()[:16]
        name = token.hex() + ".bin"
        opened = start + timedelta(seconds=i)
        labels.append(("connection", name, stamp(opened)))
        network.append({
            "kind": "connection", "object": name, "time_meaning": "tcp_accept",
            "timestamp": stamp(opened + timedelta(milliseconds=1)),
            "details": {"peer": "SERVER", "source_locator": "accept/" + name},
        })
        if write:
            written = opened + timedelta(milliseconds=2)
            confirmed = written + timedelta(milliseconds=settings["ack_ms"])
            labels.append(("file_save", name, stamp(confirmed)))
            ns = int(written.timestamp()) * 10**9 + written.microsecond * 1000
            disk.append({
                "kind": "file_write", "object": name, "timestamp": stamp(written),
                "time_meaning": "filesystem_last_write",
                "details": {"peer": "CLIENT", "source_locator": "closed/" + name, "size_bytes": size,
                            "sha256": sha256(lab_capture._payload(token, size)).hexdigest(), "mtime_ns": str(ns)},
            })
    lab_capture._export(directory, slug, network, sorted(disk, key=lambda r: r["object"]), labels)


def _digests(root):
    return {p.relative_to(root): digest(p) for p in root.rglob("*") if p.is_file()}


@pytest.fixture(scope="module")
def library(tmp_path_factory):
    root = tmp_path_factory.mktemp("lab")
    capture, out = root / "capture", root / "library"
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(lab, "collect", _fixture_collect)
        lab.capture(capture)
        patch.setattr(lab, "collect", lambda *a, **k: pytest.fail("Replay attempted a live capture"))
        original = _digests(capture)
        opened = set()
        original_open = Path.open

        def check_freeze(path, *args, **kwargs):
            if path.name == "actions.csv" and path.is_relative_to(capture):
                manifests = list(root.glob(".replay-*/library/*/*/run-manifest.json"))
                assert len(manifests) == 12, "Client diary opened before all variants were frozen"
                opened.add(path.parent.name)
            return original_open(path, *args, **kwargs)

        patch.setattr(Path, "open", check_freeze)
        report = lab.build(capture, out)
        assert opened == set(PLAN)
        patch.setattr(Path, "open", original_open)
        assert _digests(capture) == original
    assert report == read(out / "benchmark.json")
    return capture, out, report


def test_point_population_controls_and_source_omissions(library):
    capture, out, report = library
    assert report["timing"] == "point" and report["tolerance_seconds"] == 2
    assert report["case_count"] == 4
    assert report["controls"] == {"total": 16, "false_saves": 0, "unresolved": 16}
    assert report["by_action"] == {
        "connection": {"total": 80, "matched": 80, "same_second": 80},
        "file_save": {"total": 64, "matched": 64, "same_second": 48},
    }
    assert report["overall"] == {
        "total": 144, "predicted": 144, "matched": 144, "same_second": 128,
        "false_positives": 0, "missed": 0, "unresolved": 16,
        "precision": 1, "recall": 1, "f1": 1, "recovery": 128 / 144,
    }
    variants = {row["omitted"]: row["metrics"] for row in report["ablations"]}
    assert set(variants) == {"disk", "network"}
    assert variants["disk"]["matched"] == 80 and variants["disk"]["unresolved"] == 80
    assert variants["network"]["matched"] == 64 and variants["network"]["same_second"] == 48
    catalog = read(out / "catalog.json")
    assert catalog["cases"] == list(PLAN) and catalog["protocol_sha256"] == protocol.SHA256
    for slug in PLAN:
        session = out / slug
        assert digest(session / "actions.csv") == digest(capture / slug / "actions.csv")
        full = verify(session / "run")
        assert full["kind"] == "lab" and full["case_id"] == "LAB-" + slug.upper()
        assert full["event_count"] == 36 and full["finding_count"] == 40
        assert {item["source"] for item in full["evidence"]} == {"disk", "network"}
        assert all(item["clock_offset_ms"] == 0 for item in full["evidence"])
        for source in variants:
            variant = verify(session / f"without-{source}")
            assert variant["input_id"] == full["input_id"]
            assert variant["config"] == {**full["config"], "omit": [source]}


def test_client_references_and_event_lookups_stay_in_selected_session(library):
    _, out, report = library
    app = create_app(library=out)

    async def exercise():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            assert (await client.get("/api/benchmark")).json() == report
            assert (await client.get("/api/benchmark?case=windows")).status_code == 404
            for slug in ("steady", "delayed"):
                case = (await client.get("/api/case", params={"case": slug})).json()
                assert case["case_id"] == "LAB-" + slug.upper()
                with (out / slug / "actions.csv").open(encoding="utf-8", newline="") as file:
                    labels = {row["action_id"]: row for row in csv.DictReader(file)}
                findings = {row["finding_id"]: row for row in case["findings"]}
                matches = case["evaluation"]["matches"]
                assert len(matches) == len(labels) == 36
                for match in matches:
                    label = labels[match["action_id"]]
                    finding = findings[match["finding_id"]]
                    assert match["reference_utc"] == label["utc"]
                    assert (finding["action"], finding["object"]) == (label["action"], label["object"])
                    delayed = slug == "delayed" and label["action"] == "file_save"
                    assert match["delta_seconds"] == (-1 if delayed else 0)
                eid = findings[matches[0]["finding_id"]]["event_ids"][0]
                path = "/api/events/" + eid
                assert (await client.get(path, params={"case": slug})).status_code == 200
                assert (await client.get(path, params={"case": "burst"})).status_code == 404

    asyncio.run(exercise())


def test_replay_without_capture_reproduces_canonical_outputs(library, tmp_path, monkeypatch):
    capture, first, expected = library
    monkeypatch.setattr(lab, "collect", lambda *a, **k: pytest.fail("Unexpected collection"))
    second = tmp_path / "replay"
    actual = lab.build(capture, second)
    for key in ("overall", "cases", "controls", "ablations"):
        assert actual[key] == expected[key]
    for slug in PLAN:
        for run in ("run", "without-network", "without-disk"):
            for artifact in ("findings.json", "timeline.csv"):
                assert digest(second / slug / run / artifact) == digest(first / slug / run / artifact)


@pytest.mark.parametrize("target", ["steady/actions.csv", "burst/without-disk/findings.json", "benchmark.json"])
def test_modified_artifact_blocks_lab_server(library, target):
    _, out, _ = library
    path = out / target
    original = path.read_bytes()
    if target == "benchmark.json":
        report = read(path)
        report["controls"]["false_saves"] += 1
        changed = json.dumps(report).encode()
    elif target.endswith(".csv"):
        changed = original.replace(b"2026-01-01", b"2026-01-02", 1)
    else:
        changed = original + b" "
    assert changed != original
    try:
        path.write_bytes(changed)
        with pytest.raises(ValueError):
            create_app(library=out)
    finally:
        path.write_bytes(original)


def test_incomplete_collection_never_publishes_a_partial_session_set(tmp_path, monkeypatch):
    def fail_second(directory, slug, **settings):
        if slug == "burst":
            raise ValueError("Second session interrupted")
        _fixture_collect(directory, slug, **settings)

    monkeypatch.setattr(lab, "collect", fail_second)
    with pytest.raises(ValueError, match="interrupted"):
        lab.capture(tmp_path / "capture")
    assert not list(tmp_path.iterdir())


def test_changed_original_client_diary_rejected_before_scoring(library, tmp_path, monkeypatch):
    capture, _, _ = library
    copy = shutil.copytree(capture, tmp_path / "copy")
    diary = copy / "steady" / "actions.csv"
    diary.write_bytes(diary.read_bytes().replace(b"2026-01-01", b"2026-01-02", 1))
    # Exercise the receipt check without building a third set of 12 databases.
    monkeypatch.setattr(lab, "_freeze", lambda folder, *args: folder.mkdir())
    monkeypatch.setattr(lab, "score", lambda *a: pytest.fail("Scored unverified labels"))
    with pytest.raises(ValueError, match="label mismatch"):
        lab.build(copy, tmp_path / "rejected")
    assert list(tmp_path.iterdir()) == [copy]
