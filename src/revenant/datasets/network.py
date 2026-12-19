"""Project the six linked JSON records in Zeek's log-format tutorial."""

from collections import defaultdict
from datetime import datetime, timezone
from hashlib import sha256
import json
import re


SLUG = "network"
TITLE = "DNS and HTTP exchange from the Book of Zeek"
SOURCES = {
    "tutorial": {
        "url": "https://raw.githubusercontent.com/zeek/zeek-docs/"
               "a30a11fb6da620d61a8722d57a7f4ae8a73566f8/log-formats.rst",
        "sha256": "ca24601df8badbf237697dd4ad9b7e35999a04fecb05f9ef580a40bfb27f0d32",
        "title": "Book of Zeek · Zeek Log Formats and Inspection",
        "description": "Two flow summaries, two DNS records, an HTTP transaction and file metadata "
                       "from one published trace.",
    }
}
LIMITATIONS = [
    "All six records describe one short capture. Multiple logs can describe the same exchange.",
    "Addresses, names and Zeek identifiers are replaced by aliases scoped to this capture.",
    "Network file metadata does not establish a local save. No independent action labels are supplied.",
]
RULE_VERSION = "zeek-1.0"


def _section(lines, name, count):
    """Select the original JSON listing, excluding later reprints of the same data."""
    headers = [n for n, text in enumerate(lines) if text.endswith(f"/json$ cat {name}.log")]
    if len(headers) != 1:
        raise ValueError(f"Expected one Zeek {name}.log listing")
    start = headers[0] + 4  # blank line, reStructuredText literal marker, blank line
    block = lines[start:start + count]
    if len(block) != count or any(text.strip() for text in lines[start + count:start + count + 1]):
        raise ValueError(f"Unexpected row count in Zeek {name}.log")
    rows = []
    for n, line in enumerate(block, start + 1):
        row = json.loads(line, parse_float=str)
        if not isinstance(row, dict):
            raise ValueError(f"Invalid Zeek record on line {n}")
        row["_line"] = n
        rows.append(row)
    return rows


def _event(row, kind, label, meaning, flow, **details):
    # Preserve the printed precision without passing the epoch through a float.
    raw = row["ts"]
    if not isinstance(raw, str) or not re.fullmatch(r"[0-9]{10}\.[0-9]{3}(?:[0-9]{3})?", raw):
        raise ValueError("Invalid Zeek timestamp")
    seconds, fraction = raw.split(".")
    instant = datetime.fromtimestamp(int(seconds), tz=timezone.utc)
    return {
        "host": "CLIENT-01", "source": SLUG, "kind": kind, "object": label,
        "timestamp": f"{instant:%Y-%m-%dT%H:%M:%S}.{fraction}Z", "time_meaning": meaning,
        "details": {
            "input_key": "tutorial", "source_locator": f"line:{row['_line']}",
            "epoch_seconds": raw, "flow_id": flow[0], "peer": flow[1], **details,
        },
    }


def project(inputs: dict[str, bytes]) -> list[dict]:
    """Read the pinned example after the dataset registry verifies its SHA-256."""
    lines = inputs["tutorial"].decode("utf-8").splitlines()
    resolver, server = _section(lines, "conn", 2)
    queries = _section(lines, "dns", 2)
    response, = _section(lines, "files", 1)
    request, = _section(lines, "http", 1)
    dns_flow = ("FLOW-01", "RESOLVER-01")
    http_flow = ("FLOW-02", "SERVER-01")

    # Validate shared identities before replacing them with case-local aliases.
    try:
        keys = ("uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p")
        if (resolver["uid"] == server["uid"] or resolver["id.orig_h"] != server["id.orig_h"]
                or any(q[k] != resolver[k] for q in queries for k in keys)
                or any(r[k] != server[k] for r in (request, response) for k in keys)):
            raise ValueError("Inconsistent Zeek flow identities")
        if ({q["qtype_name"] for q in queries} != {"A", "AAAA"}
                or any(q["query"] != request["host"] for q in queries)
                or not any(server["id.resp_h"] in q.get("answers", []) for q in queries)
                or response["fuid"] not in request["resp_fuids"]):
            raise ValueError("Inconsistent DNS, HTTP or file references")
        events = []
        for row, service, proto, flow in ((resolver, "dns", "udp", dns_flow),
                                          (server, "http", "tcp", http_flow)):
            if row["service"] != service or row["proto"] != proto:
                raise ValueError("Unexpected Zeek flow type")
            events.append(_event(
                row, "flow", f"{service.upper()} flow to {flow[1]}", "flow_start", flow,
                service=service, protocol=proto, origin_bytes=int(row["orig_bytes"]),
                response_bytes=int(row["resp_bytes"]),
            ))
        for query in queries:
            qtype = query["qtype_name"]
            events.append(_event(
                query, "dns_query", f"{qtype} lookup for NAME-01", "dns_query", dns_flow,
                name_id="NAME-01", query_type=qtype, response_code=int(query["rcode"]),
                recorded_answers=len(query.get("answers", [])),
                answer_matches_server=server["id.resp_h"] in query.get("answers", []),
            ))
        if request["method"] != "GET" or response["is_orig"] is not False:
            raise ValueError("Unexpected HTTP exchange")
        events.append(_event(
            request, "http_request", "HTTP GET for NAME-01", "request_start", http_flow,
            name_id="NAME-01", file_id="FILE-01", status_code=int(request["status_code"]),
            response_body_bytes=int(request["response_body_len"]),
        ))
        events.append(_event(
            response, "network_file", "HTTP response FILE-01", "file_first_seen", http_flow,
            file_id="FILE-01", seen_bytes=int(response["seen_bytes"]),
            missing_bytes=int(response["missing_bytes"]),
        ))
    except (KeyError, TypeError) as exc:
        raise ValueError("Missing or invalid Zeek example fields") from exc
    return events


def findings(events: list[dict]) -> list[dict]:
    """Make a session claim only for a complete, unambiguous group in this projection."""
    groups = defaultdict(list)
    for event in events:
        details = event["details"]
        if event["source"] != SLUG or details.get("input_key") != "tutorial":
            continue
        host, peer, flow = event["host"], details.get("peer"), details.get("flow_id")
        if host and peer and flow and host != peer:
            groups[host, peer, flow].append(event)

    results = []
    for (host, peer, flow), rows in groups.items():
        if len(rows) != 3 or len({row["event_id"] for row in rows}) != 3:
            continue
        by_kind = {row["kind"]: row for row in rows}
        anchor = by_kind.get("flow")
        if not anchor or not anchor["utc"] or anchor["time_meaning"] != "flow_start":
            continue
        service = anchor["details"].get("service")
        if service == "dns":
            queries = [r["details"] for r in rows if r["kind"] == "dns_query"]
            if ({q.get("query_type") for q in queries} != {"A", "AAAA"}
                    or not queries[0].get("name_id") or queries[0]["name_id"] != queries[1].get("name_id")):
                continue
            label = f"DNS lookups for {queries[0]['name_id']}"
            reason = f"The A and AAAA queries share {flow} and both endpoints with the DNS flow."
        elif service == "http" and {"http_request", "network_file"} <= by_kind.keys():
            request = by_kind["http_request"]["details"]
            file_id = request.get("file_id")
            if not file_id or file_id != by_kind["network_file"]["details"].get("file_id"):
                continue
            label = f"HTTP exchange for {file_id}"
            reason = (f"The request and response metadata share {flow}, the same endpoints and "
                      f"the response file ID {file_id}. A local save cannot be established.")
        else:
            continue
        ids = sorted(row["event_id"] for row in rows)
        action = f"{service}_exchange"
        identity = json.dumps([RULE_VERSION, action, ids], separators=(",", ":"))
        results.append({
            "finding_id": "f-" + sha256(identity.encode()).hexdigest()[:16],
            "action": action, "host": host, "peer": peer, "object": label,
            "utc": anchor["utc"], "precision": anchor["precision"],
            "assessment": "single-source", "rule_version": RULE_VERSION,
            "rationale": reason + " The timestamp marks the flow start.",
            "event_ids": ids, "conflicts": [],
        })
    return sorted(results, key=lambda f: (f["utc"], f["finding_id"]))
