"""Exercise the full retrospective workflow with small offline study-shaped exports."""

import csv
from io import StringIO
import json

import pytest

from revenant import study
from revenant.api import create_app
from revenant.datasets import westminster as data
from revenant.pipeline import fingerprint, read, verify


def test_retrospective_refuses_other_populations_and_rule_drift(tmp_path, monkeypatch):
    monkeypatch.setattr(data, "acquire", lambda *_: pytest.fail("Opened evidence"))
    for selection in ({"paired": True}, {"holdout": True}, {"sessions": ["s8"]}):
        with pytest.raises(ValueError, match="all 12"):
            study.build(tmp_path / "out", tmp_path, retrospective=True, **selection)
    monkeypatch.setattr(study, "EPISODE_SHA", "0" * 64)
    with pytest.raises(ValueError, match="episodes.py"):
        study.build(tmp_path / "out", tmp_path, retrospective=True)
    assert not list(tmp_path.iterdir())


def test_same_counts_cannot_hide_different_action_ids():
    def case(action):
        return {"session_id": "S2", "result": {"matches": [{"action_id": action}], "missed": []}}

    with pytest.raises(ValueError, match="action populations"):
        study._changes(case("first"), case("second"))


def _csv(rows):
    stream = StringIO(newline="")
    csv.writer(stream, lineterminator="\n").writerows(rows)
    return stream.getvalue().encode()


def _diary(slug, day):
    if slug == "s2":
        tasks = [f"A0{i}" for i in range(1, 7)] * 3
    elif slug.startswith(("s4-", "s7-")):
        tasks = ["A04" if slug.startswith("s4-") else "A01"]
    else:
        tasks = data.PAIRED_TASKS.get(slug) or data.PLAN["westminster"][slug]
    rows = [("Action", "Phase", "UTC", "Note")]
    for index, task in enumerate(tasks):
        minute = f"{day}T00:{index:02}"
        # In S8 only the second start is labeled. Grouping must expose a lost match.
        start = "01" if slug == "s8" else "00"
        rows += [(task, "start", f"{minute}:{start}Z", "begin"), (task, "end", f"{minute}:05Z", "end")]
    return _csv(rows)


def _check_replay_with_rewritten_scores(folder):
    # Recompute both digests while preserving counts. Only a replay can catch the change.
    meta = verify(folder / "run")
    for error in ("match mismatch", "source score mismatch"):
        result = study.latest(folder / "run", meta)
        if error == "match mismatch":
            result["matches"][0]["finding_id"] = "different-finding"
        else:
            row = next(c for c in result["comparisons"] if c["omitted"] == "windows")
            row["unresolved_claims"][0] = "application_launch (different.exe)"
        file = folder / "run/evaluations" / f"z-{fingerprint(result)}.json"
        file.write_text(json.dumps(result))
        summary = study._summary("s2", meta, result)
        with pytest.raises(ValueError, match=error):
            study._verified_score(folder, "s2", meta, summary, folder / "actions.csv")
        file.unlink()


def test_both_rules_freeze_before_labels_and_replay_through_dashboard(tmp_path, monkeypatch):
    population = data.SESSIONS + data.HOLDOUT + data.PAIRED
    assert len(set(population)) == 12
    roles = {data.reference(slug, role)["url"]: (slug, role)
             for slug in population for role in ("security", "prefetch", "logger")}
    opened = []

    def acquire(ref, cache, download):
        assert not download
        slug, role = roles[ref["url"]]
        day = f"2026-03-{population.index(slug) + 1:02}"
        if role == "logger":
            if not opened:
                files = list(tmp_path.rglob("run-manifest.json"))
                assert len(files) == 72
                assert {read(p)["config"]["launch_rules"] for p in files} == {"intent-1", "episode-1"}
            opened.append(slug)
            return _diary(slug, day)
        assert not opened
        image = data.APPS[slug.split("-")[0]][0]
        if role == "prefetch":
            rows = [("RunTime", "ExecutableName")]
            if slug != "s5":
                rows.append((day + " 00:00:01", image))
            return _csv(rows)
        rows = [("EventId", "Channel", "Provider", "TimeCreated", "EventRecordId", "Payload")]
        for second in (0, 2):
            fields = [{"@Name": "NewProcessName", "#text": image},
                      {"@Name": "NewProcessId", "#text": str(100 + second)},
                      {"@Name": "ParentProcessName", "#text": "explorer.exe"}]
            rows.append((4688, "Security", "Microsoft-Windows-Security-Auditing", f"{day} 00:00:0{second}",
                         10 + second, json.dumps({"EventData": {"Data": fields}})))
        return _csv(rows)

    monkeypatch.setattr(data, "acquire", acquire)
    out = tmp_path / "retrospective"
    report = study.build(out, tmp_path / "cache", retrospective=True)
    assert tuple(opened) == population
    assert report["retrospective"] is True and "not independent holdouts" in report["study_note"]
    assert report["rule"] == "episode-1" and report["baseline"]["rule"] == "intent-1"
    assert report["overall"]["matched"] == 11 and report["baseline"]["overall"]["matched"] == 12
    assert report["overall"]["predicted"] == 12 and report["baseline"]["overall"]["predicted"] == 24
    for group in (report, report["baseline"]):
        assert group["overall"]["total"] == 36 and group["case_count"] == 12
        assert [row["case_count"] for row in group["ablations"]] == [12, 12]
    changes = {r["session_id"]: r for r in report["action_changes"]}
    assert changes["S8"]["lost"] == ["s8-A01-01"] and changes["S2"]["retained"] == ["s2-A01-01"]
    assert not any(row["gained"] for row in changes.values())
    catalog = read(out / "catalog.json")
    assert catalog["study"] == study.RETROSPECTIVE_ID
    for slug in population:
        current = verify(out / slug / "run")
        previous = verify(out / slug / "baseline" / "run")
        assert current["input_id"] == previous["input_id"]
        assert current["outputs"]["timeline.csv"] == previous["outputs"]["timeline.csv"]
    create_app(library=out)
    _check_replay_with_rewritten_scores(out / "s2")
    (out / "s8/baseline/without-windows/findings.json").write_text("[]")
    with pytest.raises(ValueError, match="SHA-256"):
        create_app(library=out)
