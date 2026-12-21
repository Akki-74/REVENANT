"""Synthetic Windows records only. These tests never load study recordings or labels."""

from copy import deepcopy
from datetime import datetime, timezone
import json

import pytest

from revenant import annotations, correlation
from revenant.datasets import rulepilot


ASSOCIATIONS = {"schtasks.exe": "T1053.005", "reg.exe": "T1112", "bitsadmin.exe": "T1197"}
GUID = "{decaaf00-1111-2222-3333-444455556666}"


def event(**fields):
    return {
        "System": {
            "Provider": {"#attributes": {"Name": "Microsoft-Windows-Sysmon"}},
            "Channel": "Microsoft-Windows-Sysmon/Operational",
            "Computer": "private-host.example", "EventID": 1, "EventRecordID": 345,
        },
        "EventData": {
            "UtcTime": "2026-03-11 05:06:07.089", "ProcessId": 42, "ProcessGuid": GUID,
            "Image": r"D:\Windows\System32\REG.EXE", "OriginalFileName": "reg.exe",
            "CommandLine": "private-argument", "User": r"DOMAIN\private-user",
            "RuleName": "private-rule T9999", "ParentImage": r"D:\private-parent\alias.exe",
            "ParentCommandLine": "private-parent-argument", **fields,
        },
    }


def attribution(row):
    observation = {**row, "event_id": "test-event", "host": "TEST", "source": "windows",
                   "utc": row["timestamp"], "precision": "millisecond"}
    findings = correlation.correlate([observation])
    [finding] = annotations.annotate(findings, [observation], rulepilot.mapping())
    assert finding["event_ids"] == ["test-event"]
    return finding.get("technique")


def test_projection_retains_time_and_locator_without_private_fields_or_label_hints():
    raw = event()
    before = deepcopy(raw)
    row = rulepilot.project(raw)
    assert raw == before
    assert row["kind"] == "process_start" and row["object"] == "reg.exe"
    assert row["timestamp"].endswith("Z")
    assert datetime.fromisoformat(row["timestamp"]) == datetime(2026, 3, 11, 5, 6, 7, 89000, timezone.utc)
    assert row["details"]["record_id"] == 345 and row["details"]["source_locator"]
    serialized = json.dumps(row).casefold()
    for token in ("private-", "t9999", "alias.exe", "system32", "d:", GUID.strip("{}"), "technique"):
        assert token not in serialized
    assert rulepilot.project(event(CommandLine="unrelated", User="elsewhere", RuleName="T0000")) == row


def test_opaque_identities_distinguish_hosts_and_processes_on_the_same_record_number():
    original = rulepilot.project(event())
    another = event()
    another["System"]["Computer"] = "second-private-host.example"
    assert rulepilot.project(another) != original
    assert rulepilot.project(event(ProcessGuid="{00000001-1111-2222-3333-444455556666}")) != original


@pytest.mark.parametrize("changes", [
    {"EventID": 5}, {"EventID": 4688}, {"Channel": "System"},
    {"Provider": {"#attributes": {"Name": "Other-Provider"}}},
])
def test_only_qualified_sysmon_process_starts_are_projected(changes):
    raw = event()
    raw["System"].update(changes)
    assert rulepilot.project(raw) is None


def test_mapping_is_limited_to_the_predeclared_three_associations():
    mapping = rulepilot.mapping()
    annotations.validate(mapping)
    assert len(mapping["rules"]) == len(ASSOCIATIONS)
    assert {r["object"]: r["technique"] for r in mapping["rules"]} == ASSOCIATIONS
    assert all(r["action"] == "process_start" and r["rule_version"] == "1.0"
               and r["observations"] == [{"source": "windows", "kind": "process_start"}]
               for r in mapping["rules"])


@pytest.mark.parametrize("folder", [r"C:\Windows\System32", r"z:\WINDOWS\SysWOW64"])
@pytest.mark.parametrize("name,technique", ASSOCIATIONS.items())
def test_candidate_names_are_case_insensitive_and_match_the_assigned_rule(folder, name, technique):
    row = rulepilot.project(event(Image=folder + "\\" + name.upper(), OriginalFileName=name))
    assert row["object"] == name
    assert attribution(row) == technique


@pytest.mark.parametrize("original", ["", "-", None])
def test_optional_original_name(original):
    raw = event(OriginalFileName=original)
    if original is None:
        del raw["EventData"]["OriginalFileName"]
    assert attribution(rulepilot.project(raw)) == "T1112"


@pytest.mark.parametrize("image,original", [
    (r"C:\private-dir\Windows\System32\reg.exe", "reg.exe"),
    (r"C:\Windows\System32\private-dir\reg.exe", "reg.exe"),
    (r"C:\Windows\System32x\reg.exe", "reg.exe"),
    (r"Windows\System32\reg.exe", "reg.exe"),
    (r"\\private-share\Windows\System32\reg.exe", "reg.exe"),
    (r"C:\Windows\System32\reg.exe.bak", "reg.exe"),
    (r"C:\Windows\System32\private-alias.exe", "reg.exe"),
    (r"C:\Windows\System32\reg.exe", "private-alias.exe"),
    (r"C:\Windows\System32\reg.exe", "schtasks.exe"),
])
def test_lookalikes_and_mismatched_originals_keep_the_observation_but_abstain(image, original):
    row = rulepilot.project(event(Image=image, OriginalFileName=original))
    assert row["kind"] == "process_start" and row["object"] not in ASSOCIATIONS
    assert attribution(row) is None
    serialized = json.dumps(row).casefold()
    for token in ("private-", ".exe", "system32", "windows\\"):
        assert token not in serialized
