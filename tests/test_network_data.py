"""Exercise the Zeek projector offline with an original six-record example."""

import json
from hashlib import sha256

import pytest

from revenant.datasets import network
from revenant.intake import load_case


def _listing():
    dns = {"uid": "dns-unique", "id.orig_h": "192.0.2.1", "id.orig_p": 12000,
           "id.resp_h": "192.0.2.2", "id.resp_p": 53}
    web = {**dns, "uid": "web-unique", "id.resp_h": "192.0.2.3", "id.resp_p": 80}
    question = {**dns, "query": "private.example", "rcode": 0}
    records = {
        "conn": [
            {**dns, "ts": 1700000000.000001, "service": "dns", "proto": "udp",
             "orig_bytes": 4, "resp_bytes": 8},
            {**web, "ts": 1700000000.123456, "service": "http", "proto": "tcp",
             "orig_bytes": 5, "resp_bytes": 9},
        ],
        "dns": [
            {**question, "ts": 1700000000.000002, "qtype_name": "AAAA"},
            {**question, "ts": 1700000000.000001, "qtype_name": "A", "answers": ["192.0.2.3"]},
        ],
        "files": [{**web, "ts": 1700000000.555, "fuid": "file-unique", "is_orig": False,
                   "seen_bytes": 21, "missing_bytes": 0}],
        "http": [{**web, "ts": 1700000000.444555, "method": "GET", "host": "private.example",
                  "status_code": 200, "uri": "/do-not-export", "response_body_len": 21,
                  "resp_fuids": ["file-unique"]}],
    }
    lines = []
    for name, rows in records.items():
        lines.extend([f"sample/json$ cat {name}.log", "", "::", ""])
        lines.extend(json.dumps(row) for row in rows)
        lines.append("")
    lines.append(json.dumps(records["dns"][1]))  # example repeated in a later excerpt
    return "\n".join(lines).encode()


def test_references_redaction_and_timestamp_precision():
    raw = _listing()
    rows = network.project({"tutorial": raw})
    assert len(rows) == 6
    assert {r["host"] for r in rows} == {"CLIENT-01"}
    assert rows[0]["timestamp"] == "2023-11-14T22:13:20.000001Z"
    assert rows[-1]["timestamp"] == "2023-11-14T22:13:20.555Z"
    assert [r["details"]["answer_matches_server"] for r in rows if r["kind"] == "dns_query"] == [
        False, True
    ]
    for row in rows:
        fields = row["details"]
        assert fields["input_key"] == "tutorial"
        index = int(fields["source_locator"].removeprefix("line:")) - 1
        original = json.loads(raw.splitlines()[index], parse_float=str)
        assert original["ts"] == fields["epoch_seconds"]
    serialized = json.dumps(rows)
    for private in ("192.0.2.", "private.example", "-unique", "do-not-export"):
        assert private not in serialized


@pytest.mark.parametrize("before,after", [
    (b"cat dns.log", b"cat renamed.log"),
    (b"dns-unique", b"different-id"),
    (b"file-unique", b"different-file"),
    (b"private.example", b"another.example"),
    (b"1700000000.000001", b"null"),
])
def test_reject_inconsistent_source(before, after):
    with pytest.raises(ValueError):
        network.project({"tutorial": _listing().replace(before, after, 1)})


@pytest.fixture
def events(tmp_path):
    rows = network.project({"tutorial": _listing()})
    file = tmp_path / "network.jsonl"
    data = "".join(json.dumps(row) + "\n" for row in rows).encode()
    file.write_bytes(data)
    manifest = {"case_id": "network-test", "title": "Offline test", "evidence": [{
        "evidence_id": "NET", "host": "CLIENT-01", "source": "network", "path": file.name,
        "sha256": sha256(data).hexdigest(), "size_bytes": len(data), "collector": "test",
        "collected_at": "2026-01-01T00:00:00Z",
    }]}
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    case = load_case(path)
    assert not case["rejections"]
    return case["events"]


def test_two_cited_findings_independent_of_input_order(events):
    findings = network.findings(events)
    assert findings == network.findings(list(reversed(events)))
    assert [f["action"] for f in findings] == ["dns_exchange", "http_exchange"]
    assert len({f["finding_id"] for f in findings}) == 2
    for finding, flow in zip(findings, ("FLOW-01", "FLOW-02"), strict=True):
        records = [r for r in events if r["details"]["flow_id"] == flow]
        assert finding["event_ids"] == sorted(r["event_id"] for r in records)
        assert finding["assessment"] == "single-source" and not finding["conflicts"]
        assert finding["utc"] == next(r["utc"] for r in records if r["kind"] == "flow")
        assert all(r["host"] == finding["host"] and r["details"]["peer"] == finding["peer"]
                   for r in records)


@pytest.mark.parametrize("field", ["host", "peer", "flow_id", "file_id", "input_key", "source"])
def test_mismatched_http_evidence_cannot_support_an_exchange(events, field):
    file = next(r for r in events if r["kind"] == "network_file")
    target = file if field in {"host", "source"} else file["details"]
    target[field] = "different"
    assert [f["action"] for f in network.findings(events)] == ["dns_exchange"]


def test_no_session_claim_from_flow_alone_or_duplicated_flow(events):
    flows = [e for e in events if e["kind"] == "flow"]
    assert network.findings(flows) == []
    assert network.findings(events + flows) == []
