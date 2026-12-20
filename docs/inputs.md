# Preparing a REVENANT case

Start with the [demo manifest](../fixtures/demo/manifest.json) and its [Windows records](../fixtures/demo/windows.jsonl). Keep private inputs in a local case directory. This importer reads sanitized exports in memory. Supply a small, case-specific set of files, not raw disk images, EVTX binaries, RAM dumps, or packet captures.

## Manifest

Use a UTF-8 JSON object with a nonempty `case_id`, `title`, and `evidence` array. Each entry represents one host and one source family.

| Field | Expected value |
|---|---|
| `evidence_id` | Unique, stable identifier within this case |
| `host` | Consistent host name, for example `WS01` |
| `source` | `windows`, `disk`, `memory`, or `network` |
| `path` | File relative to the manifest directory. Use forward slashes for portability. Paths must stay inside the case. |
| `sha256`, `size_bytes` | 64 hex digits and the exact byte count of the supplied file |
| `collector`, `collected_at` | Collector name and ISO timestamp with zone |
| `transfers` | Optional ordered array of prior transfers for this evidence item |
| `clock_offset_ms` | Optional signed integer added to UTC. For a host running two seconds fast, use `-2000`. Default is zero. |
| `format` | `jsonl` by default, or `csv` |
| `profile` | `canonical` by default, or one of the projections below |
| `snapshot_at` | Optional ISO image acquisition timestamp for the `volatility` profile |
| `collection_window` | Optional object with zoned ISO `start` and `end` timestamps for collection. Older events stay visible. |

Use the top-level `unavailable` array to describe a host and source family
that was never collected. Each row needs `host`, `source` and `reason`, for
example `{"host":"WS01","source":"memory","reason":"No snapshot collected"}`.
An evidence item for the same host and family conflicts with this declaration.
Run-time omissions and verified exports with zero matching records remain separate.

To record the checksum and size of a prepared export in PowerShell, use these read-only commands.

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath .\fixtures\demo\windows.jsonl
(Get-Item -LiteralPath .\fixtures\demo\windows.jsonl).Length
```

Record the expected values when preparing the case. Resolve unexpected changes before updating a manifest. The importer verifies all included bytes against the manifest before parsing the first observation. A mismatch, duplicate evidence ID, or missing required file aborts intake. An intentionally omitted source is listed separately and its file is never read. The manifest is the trust anchor, so retain a separate trusted copy.

### Prior custody transfers

Include only documented handoffs. Omit `transfers` or use `[]` if no history is available. The following synthetic fragment shows two transfers on one evidence item.

```json
{
  "transfers": [
    {"at": "2026-11-12T09:20:00Z", "from": "LAB-01", "to": "STORE-02", "note": "Sealed copy received"},
    {"at": "2026-11-12T10:00:00Z", "from": "STORE-02", "to": "REVIEW-03"}
  ]
}
```

Use distinct custodian aliases for `from` and `to`. They start with a letter or digit and contain up to 64 ASCII letters, digits, periods, underscores or hyphens. Each later sender must match the preceding recipient exactly. The collector can be a tool, so identify the first sender independently. The optional `note` is a single printable line of up to 240 characters. Keep names and sensitive details out of these fields.

Supply `at` in UTC with seconds, up to six fractional digits and a `Z` or `+00:00` suffix. Times must fall between collection and local receipt, in nondecreasing order. REVENANT preserves the supplied history in the run manifest and chains it into `custody.jsonl` before local intake. The reviewer report distinguishes supplier declarations from local handling. Declared transfers remain visible for omitted sources. A digest protects the recorded history relative to the manifest but cannot authenticate a handoff.

## Canonical observations

Provide one UTF-8 JSON object per line. This example illustrates the two perspectives on a file save. Put the first record in the workstation's Windows export and the second in the server's disk export.

```jsonl
{"timestamp":"2026-11-12T09:12:46.800Z","kind":"save_request","object":"Forecast.xlsx","details":{"peer":"FS01","channel":"Application","record_id":2026}}
{"timestamp":"2026-11-12T09:12:48.180Z","kind":"file_write","object":"Forecast.xlsx","details":{"peer":"WS01","record":706}}
```

The example assumes zero clock correction. Only label an observation `file_write` when the input records a completed write. A file timestamp alone should stay `file_metadata`. All kinds appear in the timeline. The current correlation rules recognize these specific combinations.

| Source | Kind | Fields used by the rules |
|---|---|---|
| Windows | `process_start`, `process_close` | Image name in `object`, integer `details.pid` |
| Memory | `process_snapshot` | Same image and PID, snapshot timestamp |
| Windows | `document_open` | Document identifier in `object` |
| Windows, network | `save_request`, `connection` respectively | Document identifier, client as host, server in `details.peer` |
| Disk | `file_write` | Document identifier, server as host, client in `details.peer` |

Use consistent host names and object identifiers across exports. Keep original record IDs, channels, frame numbers, and artifact metadata in `details`. Use a full document identifier if names collide. Leave unannotated traffic as a generic flow.

The CSV equivalent uses a unique header row containing `timestamp`, `kind`, and `object`. Optional fields are `details` (a quoted JSON object), `time_meaning`, and `precision`. For example,

```csv
timestamp,kind,object,details
2026-11-12T09:12:46.800Z,save_request,Forecast.xlsx,"{""peer"":""FS01""}"
```

## Structured export projections

Choose a profile when the export already contains the following fields. These mappings support specific tabular projections in CSV or JSONL. Convert nested or differently named columns before intake. The adapter retains the source row in `details`.

| Profile | Source | Columns and interpretation |
|---|---|---|
| `windows` | Windows | `LogName`, `RecordId`, `TimeCreated` (zoned ISO). If supplied, `MachineName` must match the host. Produces `windows_event`. |
| `plaso` | Disk | `display_name`, `timestamp_desc`, `timestamp` (integer Unix microseconds). Produces `disk_artifact` with the original timestamp meaning. |
| `volatility` | Memory | `PID`, `ImageFileName`. Produces `process_snapshot` at `snapshot_at`. Without that timestamp it remains undated, even if the row includes a creation time. |
| `flow` | Network | `uid`, `id.orig_h`, `id.resp_h`, `ts` (Unix seconds, fractional to microseconds). Produces `flow`. Use a decimal string for `ts` to retain trailing zeroes. |

For a structured Plaso export, the optional `artifact_type` field identifies
`registry`, `userassist`, `shellbags`, `ntfs`, `prefetch`, `amcache` or `shimcache`.
The last two produce inventory observations. An inventory entry alone cannot
establish an execution. The importer retains unknown families as generic
disk artifacts and preserves the native timestamp description.

### Flow address history

For a `flow` export, attach an optional `address_history` array to the evidence
item. Each assignment has an address, host alias, inclusive start and exclusive
end. Use zoned timestamps with seconds and up to six fractional digits.

```json
{"address_history":[
  {"address":"192.0.2.1","host":"WS01","start":"2026-04-01T00:00:00Z","end":"2026-04-01T12:00:00Z"},
  {"address":"192.0.2.1","host":"WS02","start":"2026-04-01T12:00:00Z","end":"2026-04-02T00:00:00Z"}
]}
```

Overlapping assignments for an address stop intake. The importer adds
`details.endpoint_hosts.origin` and `responder` only when address history is supplied.
Each alias is null unless the corrected flow start fits entirely inside a
single assignment at the recorded precision. The capture host, original
addresses and flow identifier remain visible. These annotations describe
the start of a flow and cannot establish a completed file operation.

## Time, citations, and gaps

Use ISO times with `Z` or a numeric offset such as `+05:30`. A canonical record with no placeable time uses `null` (empty in CSV) and appears in the undated group. An invalid date or a date without a zone is rejected. `raw_time` preserves the source value. Corrected UTC is formatted to six fractional digits, truncating any finer digits. Those digits remain in the original ISO value.

The importer infers precision from the timestamp. If a source padded a coarse value, explicitly declare a coarser `precision` such as `minute` for `09:12:00Z`. The supported labels run from `unknown` through `day`, `hour`, `minute`, `second`, `millisecond`, `microsecond`, and `nanosecond`. `time_meaning` defaults to `snapshot` for memory and `action` otherwise. Set it explicitly for metadata, collection, and other non-action records.

Each accepted row has an evidence ID and a one-based `line:N` locator. For multiline CSV records, this is the last physical line of the record. Stable event IDs derive from case ID, evidence ID, locator, and subrecord index. Reordering the file changes those references. Preserve the original bytes and assign fresh evidence IDs to new exports.

Blank lines count as skipped. Malformed JSONL rows, invalid fields, and CSV column-count errors produce rejection records with a locator and reason. A malformed CSV structure or header aborts the run because subsequent record boundaries may be unreliable.

## Additional memory snapshots

Use a separate `memory` evidence item for each sanitized CSV or JSONL projection. These four profiles describe inventory at acquisition. They never create new actions or establish when a process started, a module loaded, or a connection opened. The existing `volatility` process profile retains its original behavior.

| Profile | Required columns | Optional columns | Observation |
|---|---|---|---|
| `volatility_thread` | `PID`, `TID` | | `thread_snapshot` |
| `volatility_region` | `PID`, `RegionId`, `Size` | | `memory_region_snapshot` |
| `volatility_module` | `PID`, `Name` | `Size` | `module_snapshot` |
| `volatility_connection` | `PID`, `Proto`, `LocalAlias`, `RemoteAlias` | `State` | `connection_snapshot` |

Set `image_id` on each evidence item from the same image to a shared alias such as `RAM-01`. If absent, REVENANT uses that item's `evidence_id`. Supply the image acquisition time in `snapshot_at` with an explicit time zone. The observation stays undated if this field is absent. The separate `collected_at` value records receipt or export collection. Optional ISO `CreateTime`, `ExitTime` and `LoadTime` columns remain in `details` and never substitute for acquisition time.

Use unsigned decimal 32-bit process and thread IDs and positive decimal sizes in bytes. Aliases, region identifiers, protocols and states use up to 64 ASCII letters, digits, underscores or hyphens and start with a letter or digit. A module basename can also contain periods and has a 128-character limit. Replace endpoint addresses with aliases before import. Exclude private identifiers, paths, addresses, raw memory and all other columns.

This synthetic CSV demonstrates the connection projection.

```csv
PID,Proto,LocalAlias,RemoteAlias,State
33,TCP,CLIENT,SERVER,ESTABLISHED
```
