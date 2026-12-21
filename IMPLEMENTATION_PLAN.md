# REVENANT implementation plan

See the [product requirements document](PRD.md) for user workflows, release scope, and acceptance cases.

## Implementation status at v1.0 RC1

The [validation report](docs/v1-results.md) covers the retrospective comparison
and two additional public Windows sessions. [External validation](docs/external-validation.md)
records the RulePilot and UWF comparisons. The [field study](docs/field-study.md)
can audit supplied observations and compare them with the demo. Checked
items below describe implemented behavior on the documented structured
formats. The remaining VANTAGE comparison requires a sanitized multi-host
capture and a separate action diary from that environment. Loopback results
cannot answer the cross-host timing question.

| Milestone | Verification |
|---|---|
| M1 to M3 | [Case and export tests](tests/test_pipeline.py), [intake](tests/test_intake.py), [custody](tests/test_transfers.py) |
| M4 | [Snapshot profiles](tests/test_snapshot_profiles.py), [flow records](tests/test_network_data.py), [controlled transfers](tests/test_lab.py) |
| M5 and M6 | [Correlation](tests/test_correlation.py), [scoring](tests/test_scoring.py), [workflow](tests/test_workflow.py), [dashboard](web/tests/model.test.mjs) |
| M7 | [Reserved sessions](docs/v05-protocol.md), [reproduction checks](tests/test_v05_replay.py), [state changes](tests/test_lifecycle.py), [field workflow](tests/test_field.py) |
| M8 | [Reviewer report](src/revenant/review.py), [clean checkout check](tools/verify_release.py), [commands](docs/cli.md) |

**Research question**  
How accurately can an investigator reconstruct a sequence of events across VANTAGE hosts from disk, memory, Windows logs, and network captures? How much does each source contribute?

**First milestone**  
By day 5, import a small case, verify its inputs, reconstruct a timeline, and trace each finding back to the source record. Run this from the command line before building the dashboard.

**Planning assumptions**  
One developer, 40 working days, an initially empty workspace, and a local analysis machine. Start with synthetic records. Use sanitized, prerecorded cases and benign VANTAGE activity for subsequent work. Keep raw evidence and identifying data out of Git. This plan covers offline forensic reconstruction.

## 1. Build order

| Days | Milestone | Depends on | Exit test |
|---|---|---|---|
| 1–5 | M1. One complete case | Synthetic fixtures | One command produces a reproducible timeline and evidence references |
| 6–10 | M2. Case intake and Windows logs | M1 | Reject altered inputs, preserve originals, and account for every input record |
| 11–15 | M3. Disk artifacts | M2 | Trace a file event to the original artifact and show its timestamp meaning |
| 16–20 | M4. Memory and network | M2 | Reconstruct a benign two-host case and flag ambiguous matches |
| 21–25 | M5. Correlation and scoring | M3, M4 | Compare a frozen reconstruction with a separate answer key |
| 26–30 | M6. Analyst interface | M5 | Navigate from a timeline finding to its source records and export a filtered view |
| 31–35 | M7. Research evaluation | M5 | Produce held-out results for complete and incomplete cases |
| 36–40 | M8. Report and release | M6, M7 | Reproduce the published results from a clean checkout and sanitized inputs |

M3 and M4 can proceed independently once the input contract is stable. M6 and M7 can also proceed independently. If time gets tight, defer graphs and visual polish. Keep evidence verification, the scoring harness, and the held-out evaluation.

## 2. First five days

Use one ordinary workflow as the first fixture. A user opens a document on WS01, saves a copy to a shared folder on FS01, and closes the application. Prepare a separate answer key listing those actions, the host roles, and UTC times. Give the reconstruction pipeline only the observations.

| Day | Build | Test before moving on |
|---|---|---|
| 1 | Initialize Git, Python package, test runner, and ignored local case directories. Define a case manifest and normalized event schema. | Validate a good manifest. Reject duplicate evidence IDs and paths outside the case. |
| 2 | Create synthetic Windows, filesystem, and network JSONL fixtures. Add an unrelated background event and a duplicate observation. | Hash each input with SHA-256. Verify that changing one byte in a test copy stops ingestion. |
| 3 | Implement the JSONL reader, UTC conversion, and DuckDB tables. Preserve the original timestamp and source locator. | An invalid timestamp produces a recorded rejection. Importing the case twice leaves the same event IDs and counts. |
| 4 | Build the ordered timeline and the first rule linking a file save to the corresponding share activity. Export CSV and a Markdown case summary. | One action can cite several observations. Unrelated activity stays separate. Ambiguous evidence remains unresolved. |
| 5 | Add a separate scoring command, CLI smoke test, and quickstart. | Run without the answer key present. Freeze the output, then score it. A second run reproduces the canonical timeline. |

### Command interface

Run these commands after [installation](docs/cli.md#install-and-test) with a fresh output directory.

```powershell
revenant run --case fixtures/demo/manifest.json --out runs/demo
revenant verify --run runs/demo
revenant score --run runs/demo --truth validation/demo/actions.csv
```

The first command should produce `timeline.csv`, `findings.json`, `rejections.jsonl`, `run-manifest.json`, and `summary.md`. The last command writes metrics separately. Changing the answer key must never change the reconstruction.

## 3. Architecture and contracts

Use Python for the CLI and source adapters, DuckDB for case queries, and Parquet for normalized event exports. Add a read-only FastAPI service and a React/TypeScript dashboard once the CLI is reliable. Use one case database per run. A fresh run must leave earlier runs intact.

```text
Read-only evidence -> manifest verification -> source adapters
                                             |
                                             v
                                  normalized observations
                                             |
                                             v
                                 correlation -> findings
                                             |
                                  frozen timeline + report
                                             |
Separate answer key --------------------> evaluator
```

| Record | Required fields |
|---|---|
| Evidence item | Case ID, evidence ID, host, source kind, original relative path, byte size, SHA-256, collection time, collector |
| Observation | Stable event ID, evidence ID, source locator, host, event kind, raw time, UTC time or unknown, precision, time meaning, source-specific fields |
| Finding | Stable finding ID, action type, host roles, subject or object, time or interval, supporting event IDs, rule version, assessment, rationale, conflicting evidence, optional ATT&CK mapping |
| Run | Case ID, input hashes, tool versions, configuration hash, clock corrections, record counts, rejected records, output hashes |
| Ground truth | Action ID, action type, host roles, subject or object, reference UTC time, expected technique if applicable |

Derive event IDs from the case, evidence identity, source locator, and subrecord index. Keep the timestamp out of the ID so a documented clock correction does not create a new observation. Preserve every original record. Group duplicates in the display and retain all references.

## 4. Implementation backlog

### M2. Case intake and Windows logs

- [ ] Record VANTAGE host aliases, time zones, clock offsets, collection windows, and unavailable sources. Keep demo mode independent of VANTAGE access.
- [x] Inventory available sanitized cases and reference logs. Split development and evaluation cases by session before writing correlation rules. Reserve the evaluation labels for M7. If no independently labeled cases are available, report synthetic results separately and leave real-case accuracy unmeasured.
- [x] Add an append-only custody log for receipt, verification, transfer, and analysis. Verify input hashes before parsing and record output hashes after export.
- [x] Start with structured exports of Windows Security, Sysmon, and PowerShell logs. Map each observation to its channel, host, record ID, and export location.
- [x] Count records read, accepted, skipped, and rejected per source. Report generated observations separately because one record may produce several.
- [x] Test missing inputs, invalid time zones, reused record IDs on different hosts, and interrupted imports.

### M3. Disk artifacts

- [x] Import a [Plaso](https://plaso.readthedocs.io/en/latest/) timeline export. Begin with NTFS metadata and Prefetch. Add Registry, Amcache, Shimcache, UserAssist, and Shellbags as sample coverage permits.
- [x] Retain the artifact type and timestamp meaning. Store NTFS timestamp families separately. Treat discrepancies as leads to investigate and document alternative explanations.
- [x] Add a case where an application appears in inventory without corroborating execution evidence. The report must distinguish presence from execution.

### M4. Memory and network

- [x] Import sanitized [Volatility 3](https://volatility3.readthedocs.io/en/latest/) process, thread, memory-region, module, and connection exports. Keep the image ID and acquisition time.
- [x] Import packet or flow summaries with capture ID, frame or flow reference, endpoints, and time range. Preserve host-to-address mappings over time.
- [x] Test a reused process ID and a changing host address. Require host and time context before joining records. Keep snapshot time distinct from action time.
- [ ] Compare the first synthetic case with a benign VANTAGE file-sharing session. Record any sources unavailable in the lab.

### M5. Correlation and scoring

- [x] Define rules for a process lifetime, a file operation, and a cross-host connection. Each rule declares required fields, allowed time uncertainty, exclusions, and supporting records.
- [x] Represent observations and inferred actions separately. Label conclusions as corroborated, single-source, or unresolved. Show why a rule matched.
- [x] Apply documented clock offsets before matching. Preserve raw times. Keep unknown or coarse times visible without inventing precision.
- [x] Freeze the reconstruction and matching rules before opening the answer key. Match actions one-to-one by action type, host roles, object identity, and predefined time constraints. Resolve ties deterministically and report ambiguous cases.
- [x] Test duplicate predictions, missed actions, wrong-host matches, second boundaries, and a case with no predicted actions.

### M6. Analyst interface

- [x] Add read-only endpoints for case summary, paginated events, findings, individual evidence references, and filtered exports. Bind the local demo to loopback.
- [x] Build a timeline with host, source, time, and assessment filters. Show evidence gaps and original timestamp precision.
- [x] Add a finding detail panel with the rationale, related observations, source locators, and contradictory records.
- [x] Verify that the UI, CLI, and exported CSV return identical event IDs for the same filters. Add a process graph only after this passes.

### M7. Research evaluation

Use a development case to tune the pipeline. Reserve separate cases for final scoring. Aim for at least 100 labeled actions across multiple held-out cases. Report the actual sample size and the results per case.

| Measure | Definition | Target |
|---|---|---|
| Same-second recovery | Unique correctly matched actions in the same UTC calendar second divided by all reference actions | Above 95% |
| Precision | Correctly matched predictions divided by all predicted actions | Report measured value |
| Technique coverage | Distinct in-scope ATT&CK techniques supported by cited evidence divided by distinct reference techniques | 100% |
| Evidence traceability | Published findings with resolvable source references divided by all published findings | 100% |
| Reproducibility | Compare canonical timeline and finding hashes across repeat runs with identical inputs and versions | Identical |

Missed actions and timestamps too coarse to establish the second count against same-second recovery. With 100 reference actions, 96 must qualify to exceed 95%. Mark empty denominators as not applicable. Report false positives and misses as raw counts. Keep the targets separate from measured results.

Run the same held-out case with all sources, then omit one source at a time using analysis configuration. Leave originals untouched. Compare recovery, precision, and unresolved findings. Include one worked example showing which evidence changed an investigator's conclusion.

### M8. Report and release

- [x] Publish a sanitized demonstration case, setup instructions, locked dependencies, and expected output hashes.
- [x] Write the investigation report with scope, custody history, timeline, source citations, conflicting evidence, limitations, and measured results.
- [x] Include an ATT&CK coverage matrix linking each supported technique to findings. List unsupported techniques explicitly.
- [x] Repeat the demo from a clean checkout. Confirm that no raw images, private case data, or sensitive identifiers appear in the release.

## 5. Proposed repository layout

```text
REVENANT/
  pyproject.toml
  src/revenant/
    cli.py
    intake/
    adapters/
    schema/
    correlation/
    export/
    api/
  web/
  fixtures/demo/       # Small synthetic inputs only
  validation/          # Answer keys and independent scorer
  tests/
  docs/
  cases/               # Local originals, excluded from Git
  runs/                # Local derived data, excluded from Git
```

**Release criterion**  
A reviewer can reconstruct a sanitized case without the answer key, follow a reported action to its original records, reproduce the scores, and explain what changed when one evidence source was unavailable.
