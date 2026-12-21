# REVENANT product requirements document

**Draft v0.1 · 17 December 2026 · Local forensic analysis for VANTAGE**

[Implementation plan](IMPLEMENTATION_PLAN.md) · [Release requirements](#release-requirements) · [Acceptance cases](#acceptance-cases) · [Research evaluation](#research-evaluation)

## Product decision

Build a local tool that lets an investigator reconstruct a sequence of events across Windows hosts and show the evidence behind each conclusion. A reviewer should be able to select a finding, inspect the records that support or contradict it, and reproduce the result independently.

The first release answers three questions.

1. What happened, on which hosts, and how precisely can we place it in time?
2. Which records support that account, and where is the evidence incomplete?
3. How much does each evidence source change the reconstruction?

## Who needs it

| User | Problem | Successful outcome |
|---|---|---|
| Investigator | Several records may describe the same action, and host clocks may disagree. | Reconstruct one action across hosts without double-counting it or hiding conflicting times. |
| Researcher | A plausible narrative can still miss actions or infer events that never happened. | Compare a frozen reconstruction with an independent answer key and quantify errors. |
| Reviewer | A report alone makes it hard to check the reasoning behind a claim. | Follow a citation to a specific record and reproduce the published result from the sanitized case. |

## First user journey

An investigator wants to know whether a document opened on **WS01** was saved to a shared folder on **FS01**.

1. Open a case manifest. Check which hosts, time ranges, and evidence sources are present and whether the inputs passed verification.
2. Filter the timeline to the two hosts and the document. See the original timestamps alongside the normalized UTC times.
3. Select the proposed save. Inspect the workstation observation, server file record, and related network activity. See why the tool linked them.
4. Remove the server records from a comparison run. Check whether the remaining evidence still supports a completed save. A connection alone leaves completion unresolved.
5. Export the finding with its citations and limitations. Compare both runs against the answer key after reconstruction.

## Scope and release boundaries

| Stage | What the user receives |
|---|---|
| First demo · M1 | A command-line workflow for a synthetic two-host case, verified inputs, a timeline, cited findings, and separate scoring. It works without VANTAGE access. |
| Version 1 · M2–M8 | Structured evidence imports, cross-host correlation, a local read-only dashboard, filtered exports, independent evaluation, and a reproducible case report. |
| Later | Process graphs, analyst annotations, PDF export, and additional artifact formats. |

Version 1 uses synthetic records, sanitized prerecorded cases, and benign VANTAGE sessions. It accepts structured exports from existing forensic tools. Live endpoint collection, direct parsing of raw disk and memory images, adversary execution, automated remediation, and multi-user hosting are outside this release.

## Release requirements

All requirements below are necessary for version 1. Milestones refer to the [implementation plan](IMPLEMENTATION_PLAN.md).

| ID | Capability | Acceptance condition | Milestone |
|---|---|---|---|
| R01 | Verify case inputs | Check each declared input against its SHA-256 digest before parsing. A missing required file or mismatch stops the run and identifies the affected item. Record intentionally omitted sources separately. | M1–M2 |
| R02 | Account for evidence | Support Windows event exports, disk artifact timelines, memory analysis exports, and packet or flow summaries. Show accepted, skipped, and rejected input counts with reasons. Keep evidence IDs and record locations. | M2–M4 |
| R03 | Preserve time meaning | Retain original time, precision, time zone if known, UTC conversion, and clock correction. Distinguish snapshot time from action time. Keep unplaceable events visible in an undated group. | M1–M5 |
| R04 | Explain findings | Separate source observations from inferred actions. Each finding lists host roles, time or interval, reasoning, rule version, supporting records, and conflicts. Duplicate observations cannot create extra actions. | M4–M5 |
| R05 | Explore a case | Filter by time, host, source, and assessment. Open a finding and follow a citation without losing the filter state. Distinguish no matching events from missing evidence. | M6 |
| R06 | Export the investigation | Provide a CSV timeline, JSON findings, and a Markdown report with scope, evidence gaps, and run ID. Identical filters yield the same event IDs in the CLI, dashboard, and CSV. | M1, M6, M8 |
| R07 | Evaluate independently | Reconstruct without access to the answer key. Score frozen outputs with one-to-one matching. Changing the answer key changes only the evaluation. | M5, M7 |
| R08 | Compare evidence sources | Repeat a case with one source omitted at a time. Show changes in recovered actions, unsupported predictions, and unresolved findings. Preserve the original case and previous runs. | M7 |
| R09 | Reproduce results | Publish a sanitized demo, tool versions, configuration, input hashes, and expected output hashes. A clean checkout reproduces the canonical timeline and findings. | M8 |

### What the investigator sees

- **Case overview** shows host coverage, collection windows, integrity checks, clock corrections, missing sources, and rejected records.
- **Timeline** shows observations and inferred actions as distinct entries. Sorting is stable when timestamps tie. A tie alone establishes no causal order.
- **Finding details** show the claim, source references, conflicting observations, and the reason for its assessment. The investigator can inspect original and corrected times side by side.
- **Evaluation view** shows per-case scores, missed actions, false positives, and the effect of omitting each source. An unscored run displays “Not evaluated”.

Use **corroborated** when independent observations support the claim, **single-source** when only one source supports it, and **unresolved** when evidence is insufficient or conflicting. Two exports of the same underlying record count as one source.

### Data handling

Keep processing local and bind the dashboard to loopback. Open original evidence read-only. Record receipt, verification, transfer, and analysis in the custody history. Store derived results separately for every run. Exclude private cases and generated reports from version control by default. Publish only reviewed, sanitized examples.

## Acceptance cases

| ID | Test case | Expected outcome | Requirements |
|---|---|---|---|
| A1 | A synthetic file save has workstation, server, and network records plus a duplicate. | One save appears with references to the supporting records. The duplicate remains inspectable. | R02, R04 |
| A2 | One byte changes in a verified test input. | The new run stops before parsing, identifies the mismatch, and leaves the earlier run intact. | R01, R08 |
| A3 | Two hosts reuse a process ID. One record has only minute precision. | The ID alone never joins the hosts. The coarse record cannot establish an exact second. | R03, R04 |
| A4 | A comparison run has a connection record and no evidence of a completed write. | Completion remains unresolved. The comparison identifies the omitted source and changed conclusion. | R04, R08 |
| A5 | An investigator filters by host and time, opens a citation, returns, and exports. | Filters persist. The CSV contains exactly the matching event IDs, including records beyond page one. | R05, R06 |
| A6 | A reviewer reruns the case and then changes one answer-key label. | Canonical output hashes stay identical. Only the affected evaluation results change. | R07, R09 |

## Research evaluation

Reserve separate sessions for evaluation before tuning rules. Aim for at least 100 labeled actions across multiple held-out cases. Publish actual case counts, action counts, and per-case scores. Report synthetic and independently labeled results separately.

| Measure | How to evaluate | Decision |
|---|---|---|
| Same-second recovery | Count each correctly matched action in the same UTC calendar second once. Divide by all reference actions, including misses. | Research target above 95% |
| Precision | Divide correct predictions by all predicted actions. Report false positives and unresolved findings separately. | Publish the measured result |
| ATT&CK coverage | Divide distinct in-scope reference techniques supported by cited findings by all distinct in-scope reference techniques. | Research target 100% |
| Traceability | Resolve every published finding to its supporting records. | Release requires 100% |
| Reproducibility | Compare canonical timeline and finding hashes for identical inputs, configuration, and versions. | Release requires identical hashes |

An empty denominator is **not applicable**. If independent labels are unavailable, mark real-case accuracy **unmeasured**. Missing a research target is a result worth reporting. Untraceable claims or irreproducible outputs block release.

## Release checklist

The v1.0 RC1 checks below cover the local software and sanitized examples.
The [validation report](docs/v1-results.md) identifies the missing VANTAGE
comparison and the limited external action population. The [technique
comparison](docs/external-validation.md) measures agreement with two public
studies and documents the remaining coverage gaps.
The clean checkout check exercises the bundled demo with no private inputs.

- [x] All six acceptance cases pass and each supported source family has a tested sample.
- [x] The demo runs from a clean checkout without private data or a live VANTAGE connection.
- [x] The report documents evidence gaps, measured results, and at least one conclusion that changed when a source was omitted.
- [x] A reviewer can trace every published finding and reproduce the demo scores.
- [x] The release contains only reviewed, sanitized case material.

**Decisions to validate during M2**  
Inventory the available VANTAGE exports and independent labels. Record a representative case size and the analysis machine's specifications before setting import-time or dashboard-latency targets.
