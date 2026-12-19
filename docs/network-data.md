# DNS and HTTP in one Zeek capture

The [Book of Zeek worked example](https://docs.zeek.org/en/v8.1.2/log-formats.html#zeek-json-format-logs) prints several views of one short, prerecorded session. REVENANT imports the **six JSON observations** from the original listings in the [pinned tutorial source](https://github.com/zeek/zeek-docs/blob/a30a11fb6da620d61a8722d57a7f4ae8a73566f8/log-formats.rst?plain=1#L445-L479). It ignores repeated formatting examples and the unrelated packet filter initialization record. No packet capture or live connection to the recorded endpoints is needed.

The [network projector](../src/revenant/datasets/network.py) identifies the source as `tutorial`. The registry checks the document against SHA-256 `ca24601df8badbf237697dd4ad9b7e35999a04fecb05f9ef580a40bfb27f0d32`. Each observation preserves the one-based original line number in `details.source_locator` and the printed Unix time in `details.epoch_seconds`.

## Follow the evidence

All timestamps below are UTC on 5 June 2020. Search the timeline for `FLOW-01` or `FLOW-02` to isolate the three observations behind each finding.

| Time | Source line | What the record shows |
|---|---:|---|
| 14:39:59.305988 | 449 | The DNS flow starts between CLIENT-01 and RESOLVER-01. |
| 14:39:59.305988 | 459 | The A lookup for NAME-01 records an answer matching SERVER-01. |
| 14:39:59.306059 | 458 | The AAAA lookup for the same name has no recorded answer. |
| 14:39:59.430166 | 450 | The HTTP flow starts between CLIENT-01 and SERVER-01. |
| 14:39:59.512593 | 479 | The HTTP transaction records a GET, status 200 and a reference to FILE-01. |
| 14:39:59.604 | 469 | The network file record reports 39 bytes observed for FILE-01. |

The first two records share a timestamp. Their displayed order cannot establish causality. The two DNS queries appear in reverse time order in the source. The importer preserves the printed millisecond precision on line 469 and microsecond precision on the other five lines.

## Interpret the two findings

The projector checks the Zeek flow identifiers and endpoints before assigning local aliases. It also checks the association between the HTTP transaction and its response file identifier. The projection omits addresses, original names, ports, raw identifiers, URLs, and user-agent strings.

Each finding is **single-source**. The DNS finding links both query types to one flow. The HTTP finding links the request and response metadata to another. Each timestamp marks the flow start. Both findings depend on the same capture, so neither supplies independent confirmation of the other. A network observation cannot establish whether the client saved a file to disk or which user initiated the request. No independent answer key is available for this capture.
