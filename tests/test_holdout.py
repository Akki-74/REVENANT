"""Offline split and label isolation checks using generated study-shaped exports."""

import csv
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path

import pytest

from revenant import datasets, protocol, study
from revenant.api import create_app
from revenant.datasets import westminster
from revenant.pipeline import read, verify


LAUNCHES = {
    "s8": (("A01", "cmd.exe"), ("A05", "powershell.exe")),
    "s9": (("A01", "chrome.exe"),),
}


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    monkeypatch.setattr(datasets, "urlopen", lambda *_a, **_kw: pytest.fail("Unexpected HTTP request"))


def test_development_and_holdout_defaults_are_disjoint(tmp_path, monkeypatch):
    legacy = {"s2", "s4-r1", "s4-r2", "s4-r3", "s7-r1", "s7-r2", "s7-r3"}
    assert set(westminster.PINS) == set(westminster.SESSIONS) == legacy
    assert set(westminster.HOLDOUT_PINS) == set(westminster.HOLDOUT) == set(LAUNCHES)
    assert study.HOLDOUT_ID != study.ID
    frozen = []

    class StopAtLabels(Exception):
        pass

    def stop(*args):
        raise StopAtLabels

    monkeypatch.setattr(study, "_freeze", lambda folder, slug, cache, download: frozen.append(slug))
    monkeypatch.setattr(westminster, "labels", stop)
    with pytest.raises(StopAtLabels):
        study.build(tmp_path / "development", tmp_path / "cache")
    assert set(frozen) == legacy and len(frozen) == len(legacy)


@pytest.mark.parametrize("holdout,sessions", [
    (False, ["s8", "s9"]), (False, ["s2", "s8"]),
    (True, []), (True, ["s8"]), (True, ["s9"]), (True, ["s8", "s8"]),
    (True, ["s9", "s8"]), (True, ["s2", "s9"]), (True, ["s8", "s9", "s4-r1"]),
])
def test_bad_selection_fails_before_any_acquisition(tmp_path, monkeypatch, holdout, sessions):
    monkeypatch.setattr(westminster, "acquire", lambda *_: pytest.fail("Opened an input"))
    with pytest.raises(ValueError):
        study.build(tmp_path / "out", tmp_path / "cache", sessions, holdout=holdout)
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("field,legacy_role", [("path", "prefetch"), ("sha256", "security")])
def test_reused_development_input_fails_before_acquisition(tmp_path, monkeypatch, field, legacy_role):
    old = westminster.PINS["s2"][legacy_role]
    monkeypatch.setitem(westminster.HOLDOUT_PINS["s8"]["logger"], field, old[field])
    monkeypatch.setattr(westminster, "acquire", lambda *_: pytest.fail("Opened an overlapping input"))
    with pytest.raises(ValueError):
        study.build(tmp_path / "out", tmp_path / "cache", holdout=True)
    assert not list(tmp_path.iterdir())


def _csv(rows):
    file = StringIO(newline="")
    csv.writer(file, lineterminator="\n").writerows(rows)
    return file.getvalue().encode()


def _cache(directory, monkeypatch, second_task="A05"):
    directory.mkdir()
    for index, (slug, apps) in enumerate(LAUNCHES.items(), 1):
        day = f"2026-07-0{index}"
        security = [("EventId", "Channel", "Provider", "TimeCreated", "EventRecordId", "Payload")]
        prefetch = [("RunTime", "ExecutableName")]
        diary = [("Action", "Phase", "UTC", "Note")]
        for number, (task, image) in enumerate(apps, 1):
            minute = f"{day} 10:0{number}"
            fields = [
                {"@Name": "NewProcessName", "#text": image},
                {"@Name": "NewProcessId", "#text": hex(number)},
                {"@Name": "ParentProcessName", "#text": "explorer.exe"},
            ]
            security.append((4688, "Security", "Microsoft-Windows-Security-Auditing",
                             minute + ":01.1234567", number, json.dumps({"EventData": {"Data": fields}})))
            prefetch.append((minute + ":01", image.upper()))
            if task == "A05":
                task = second_task
            start = minute.replace(" ", "T")
            diary.extend([(task, "start", start + ":00Z", "begin"),
                          (task, "end", start + ":03Z", "done")])
        for role, rows in (("security", security), ("prefetch", prefetch), ("logger", diary)):
            blob = _csv(rows)
            digest = sha256(blob).hexdigest()
            (directory / digest).write_bytes(blob)
            monkeypatch.setitem(westminster.HOLDOUT_PINS[slug][role], "sha256", digest)
    return directory


@pytest.mark.parametrize("replacement", ["A01", "A03"])
def test_duplicate_or_unscored_task_cannot_replace_missing_launch(tmp_path, monkeypatch, replacement):
    cache = _cache(tmp_path / "cache", monkeypatch, second_task=replacement)
    with pytest.raises(ValueError):
        westminster.labels("s8", cache, False)
    with pytest.raises(ValueError):
        study.build(tmp_path / "out", cache, holdout=True)
    assert list(tmp_path.iterdir()) == [cache]


def test_holdout_freezes_all_variants_before_diaries_and_preserves_split(tmp_path, monkeypatch):
    cache = _cache(tmp_path / "cache", monkeypatch)
    allowed = {westminster.reference(slug, role)["url"]: (slug, role)
               for slug in LAUNCHES for role in ("security", "prefetch", "logger")}
    original = westminster.acquire
    diaries = []
    frozen = {(slug, run) for slug in LAUNCHES for run in ("run", "without-disk", "without-windows")}

    def acquire(ref, cache, download):
        slug, role = allowed[ref["url"]]
        if role == "logger":
            manifests = list(tmp_path.rglob("run-manifest.json"))
            assert {(m.parent.parent.name, m.parent.name) for m in manifests} == frozen
            for manifest in manifests:
                meta = verify(manifest.parent)
                assert meta["case_id"] == "PUBLIC-" + manifest.parent.parent.name.upper()
                assert {allowed[r["url"]][1] for r in meta["provenance"]} == {"security", "prefetch"}
            diaries.append(slug)
        else:
            assert not diaries, "Evidence opened after scoring began"
        return original(ref, cache, download)

    monkeypatch.setattr(westminster, "acquire", acquire)
    out = tmp_path / "out"
    report = study.build(out, cache, holdout=True)
    assert sorted(diaries) == ["s8", "s9"]
    assert report["timing"] == "interval" and report["case_count"] == 2
    assert report["overall"]["total"] == 3
    assert {row["session_id"] for row in report["cases"]} == {"S8", "S9"}
    for slug, expected in LAUNCHES.items():
        with (out / slug / "actions.csv").open(encoding="utf-8", newline="") as file:
            labels = list(csv.DictReader(file))
        assert [(r["action_id"].split("-")[1], r["object"]) for r in labels] == list(expected)
    catalog = read(out / "catalog.json")
    assert catalog["study"] == study.HOLDOUT_ID
    assert set(catalog["cases"]) == set(catalog["summaries"]) == set(LAUNCHES)
    create_app(library=out)
    for change in ({"study": study.ID}, {"cases": ["s8"]}, {"cases": ["s8", "s2"]}):
        (out / "catalog.json").write_text(json.dumps({**catalog, **change}), encoding="utf-8")
        with pytest.raises(ValueError):
            create_app(library=out)


def test_refuse_scoring_drift_before_collection(tmp_path, monkeypatch):
    monkeypatch.setitem(protocol.PLAN["sha256"], "scoring", "0" * 64)
    with pytest.raises(ValueError, match="drift"):
        study.build(tmp_path / "out", tmp_path / "empty", holdout=True)
    assert not (tmp_path / "out").exists()


def test_replay_fixed_holdout_from_cache(tmp_path):
    project = Path(__file__).resolve().parents[1]
    cache = project / "cases" / "source-cache"
    if not all((cache / item["sha256"]).is_file() for group in westminster.HOLDOUT_PINS.values()
               for item in group.values()):
        pytest.skip("Optional holdout data unavailable")
    out = tmp_path / "holdout"
    report = study.build(out, cache, holdout=True)
    catalog = read(out / "catalog.json")
    for slug, row in catalog["summaries"].items():
        row.pop("evaluation_sha256")
        for family in ("disk", "windows"):
            other = verify(out / slug / ("without-" + family))
            row["without_" + family + "_sha256"] = other["outputs"]["findings.json"]
    assert {**catalog, "overall": report["overall"]} == read(project / "validation/holdout/expected.json")
    create_app(library=out)
