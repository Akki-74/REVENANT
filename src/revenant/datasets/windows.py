"""Offline process lifecycle projection from Nextron's benign Windows Server baseline."""

from collections import defaultdict
from datetime import datetime
from io import BytesIO
import json
from pathlib import PureWindowsPath
import tarfile

from evtx import PyEvtxParser

SLUG = "windows"
TITLE = "Windows Server 2022 · Process activity"
SOURCES = {
    "baseline": {
        "title": "Nextron Systems · EVTX baseline v0.8.5",
        "url": "https://github.com/NextronSystems/evtx-baseline/releases/download/v0.8.5/win2022-evtx.tgz",
        "sha256": "29406757f9761b56372d40550c9bef4eb2bf82ec21ba15115910742b03c4aab2",
        "description": "Windows Server 2022 baseline. Sysmon process events from 14:00 to 14:05 UTC on 4 April 2022.",
    }
}
LIMITATIONS = [
    "Only process starts and exits in the five-minute window are projected. Some lifetimes extend outside it.",
    "The host uses an alias. Only image basenames, process IDs, times and source references are retained.",
    "Security events are reserved for a separate channel comparison after reconstruction. Agreement is not ground truth.",
]
SYSMON = "Microsoft-Windows-Sysmon%4Operational"
SECURITY = "Security"
WINDOW = ("2022-04-04T14:00:00", "2022-04-04T14:05:00")
TOLERANCE_MS = 2000


def _channel(blob: bytes, channel: str):
    """Read a single allowlisted member in memory. Never unpack the archive to disk."""
    name = f"win2022-evtx/{channel}.evtx"
    with tarfile.open(fileobj=BytesIO(blob), mode="r:gz") as bundle:
        member = bundle.getmember(name)
        if not member.isfile() or not 0 < member.size <= 240 * 1024**2:
            raise ValueError(f"Invalid baseline member {name}")
        with bundle.extractfile(member) as stream:
            data = BytesIO(stream.read())
    for record in PyEvtxParser(data).records_json():
        # Filter on the event log's record time, not the observed action time.
        if WINDOW[0] <= record["timestamp"] < WINDOW[1]:
            yield json.loads(record["data"])["Event"]


def _rows(events, channel):
    sysmon = channel == SYSMON
    ids = {1: "process_start", 5: "process_close"} if sysmon else {4688: "process_start", 4689: "process_close"}
    hosts = set()
    for event in events:
        system = event["System"]
        eid = int(system["EventID"])
        if eid not in ids:
            continue
        provider = system["Provider"]["#attributes"]["Name"]
        if provider != ("Microsoft-Windows-Sysmon" if sysmon else "Microsoft-Windows-Security-Auditing"):
            raise ValueError("Unexpected process event provider")
        hosts.add(system["Computer"])
        if len(hosts) > 1:
            raise ValueError("Baseline slice spans more than one machine")
        fields = event["EventData"]
        logged = system["TimeCreated"]["#attributes"]["SystemTime"]
        if sysmon:
            stamp = fields["UtcTime"].replace(" ", "T") + "Z"
            pid = int(fields["ProcessId"])
            image = fields["Image"]
        else:
            stamp = logged
            pid = int(str(fields["NewProcessId" if eid == 4688 else "ProcessId"]), 0)
            image = fields["NewProcessName" if eid == 4688 else "ProcessName"]
        basename = PureWindowsPath(image).name
        if not basename or not stamp.endswith("Z"):
            raise ValueError("Unusable process identity or time")
        number = int(system["EventRecordID"])
        yield {
            "host": "SERVER-01", "source": SLUG, "kind": ids[eid], "object": basename,
            "timestamp": stamp, "time_meaning": "action" if sysmon else "logged",
            "details": {"input_key": "baseline", "source_locator": f"{channel}.evtx#record={number}",
                        "channel": "Sysmon" if sysmon else SECURITY, "event_id": eid, "record_id": number,
                        "pid": pid, "logged_utc": logged},
        }


def project(inputs):
    return list(_rows(_channel(inputs["baseline"], SYSMON), SYSMON))


def compare(primary, reference):
    """Pair unique process events conservatively. Exclude ambiguous pairings."""
    def key(row):
        return row["host"], row["kind"], row["object"].casefold(), row["details"]["pid"]

    groups = defaultdict(list)
    for i, event in enumerate(primary):
        groups[key(event)].append((i, datetime.fromisoformat(event["utc"])))
    candidates = defaultdict(list)
    counts = defaultdict(int)
    for j, row in enumerate(reference):
        when = datetime.fromisoformat(row["timestamp"])
        for i, stamp in groups[key(row)]:
            delta = stamp - when
            if abs(delta.total_seconds()) * 1000 <= TOLERANCE_MS:
                same = stamp.replace(microsecond=0) == when.replace(microsecond=0)
                candidates[j].append((i, round(delta.total_seconds() * 1_000_000), same))
                counts[i] += 1
    pairs = []
    matched_primary, matched_ref = set(), set()
    for j, options in candidates.items():
        if len(options) != 1 or counts[options[0][0]] != 1:
            continue
        i, difference, same = options[0]
        matched_primary.add(i)
        matched_ref.add(j)
        pairs.append({"event_id": primary[i]["event_id"],
                      "reference_locator": reference[j]["details"]["source_locator"],
                      "delta_microseconds": difference, "same_second": same})
    stats = {
        "primary": "Sysmon", "reference": "Windows Security", "predicted": len(primary),
        "total": len(reference), "matched": len(pairs), "same_second": sum(p["same_second"] for p in pairs),
        "unmatched_primary": len(primary) - len(pairs), "unmatched_reference": len(reference) - len(pairs),
        "tolerance_ms": TOLERANCE_MS,
        "description": "Unique pairs share a host, process ID, image name and action within two seconds. "
                       "Sysmon supplies action time and Security supplies log time. Agreement does not establish accuracy.",
    }
    return {"summary": stats, "pairs": pairs,
            "unpaired_primary": [r["event_id"] for i, r in enumerate(primary) if i not in matched_primary],
            "unpaired_reference": [r["details"]["source_locator"] for j, r in enumerate(reference)
                                   if j not in matched_ref]}


def cross_check(inputs, primary):
    # Confirm the alias denotes the same machine in both logs before matching.
    blob = inputs["baseline"]
    hosts = {e["System"]["Computer"] for e in _channel(blob, SYSMON)}
    def security_events():
        for event in _channel(blob, SECURITY):
            if len(hosts) != 1 or event["System"]["Computer"] not in hosts:
                raise ValueError("The two channels do not represent one machine")
            yield event

    secondary = list(_rows(security_events(), SECURITY))
    result = compare(primary, secondary)
    by_id = {e["event_id"]: e for e in primary}
    by_locator = {r["details"]["source_locator"]: r for r in secondary}
    for pair in result["pairs"]:
        observation = by_id[pair["event_id"]]
        pair.update(primary_locator=observation["details"]["source_locator"],
                    action=observation["kind"], image=observation["object"],
                    primary_utc=observation["utc"], pid=observation["details"]["pid"],
                    reference_utc=by_locator[pair["reference_locator"]]["timestamp"])
    return result
