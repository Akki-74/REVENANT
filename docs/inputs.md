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
| `clock_offset_ms` | Optional signed integer added to UTC. For a host running two seconds fast, use `-2000`. Default is zero. |
| `format` | `jsonl` by default, or `csv` |
| `profile` | `canonical` by default, or one of the projections below |
| `snapshot_at` | Optional ISO image acquisition timestamp for the `volatility` profile |

To record the checksum and size of a prepared export in PowerShell, use these read-only commands.

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath .\fixtures\demo\windows.jsonl
(Get-Item -LiteralPath .\fixtures\demo\windows.jsonl).Length
```

Record the expected values when preparing the case. Resolve unexpected changes before updating a manifest. The importer verifies all included bytes against the manifest before parsing the first observation. A mismatch, duplicate evidence ID, or missing required file aborts intake. An intentionally omitted source is listed separately and its file is never read. The manifest is the trust anchor, so retain a separate trusted copy.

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

## Time, citations, and gaps

Use ISO times with `Z` or a numeric offset such as `+05:30`. A canonical record with no placeable time uses `null` (empty in CSV) and appears in the undated group. An invalid date or a date without a zone is rejected. `raw_time` preserves the source value. Corrected UTC is formatted to six fractional digits, truncating any finer digits. Those digits remain in the original ISO value.

The importer infers precision from the timestamp. If a source padded a coarse value, explicitly declare a coarser `precision` such as `minute` for `09:12:00Z`. The supported labels run from `unknown` through `day`, `hour`, `minute`, `second`, `millisecond`, `microsecond`, and `nanosecond`. `time_meaning` defaults to `snapshot` for memory and `action` otherwise. Set it explicitly for metadata, collection, and other non-action records.

Each accepted row has an evidence ID and a one-based `line:N` locator. For multiline CSV records, this is the last physical line of the record. Stable event IDs derive from case ID, evidence ID, locator, and subrecord index. Reordering the file changes those references. Preserve the original bytes and assign fresh evidence IDs to new exports.

Blank lines count as skipped. Malformed JSONL rows, invalid fields, and CSV column-count errors produce rejection records with a locator and reason. A malformed CSV structure or header aborts the run because subsequent record boundaries may be unreliable.
