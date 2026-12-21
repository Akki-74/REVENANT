# External technique agreement protocol

This is an offline test of REVENANT process-start annotations. The
[RulePilot authors](https://sites.google.com/view/rulepilot/dataset)
provide controlled Windows recordings and their own positive event labels.
See [section 4.1.3 of the paper](https://arxiv.org/pdf/2511.12224#page=7).
These are independent of REVENANT. They are drawn from the same telemetry,
so they cannot validate the clock or establish malicious intent.

## Decisions fixed before opening the answer files

The archive directory, published example and documentation were visible
when selecting scope. The labels are external, but the test is not blind to
the list of techniques. The downloaded ZIP has 13 technique-specific text
answer files and 14 ordinary EVTX exports, including a second export in one
group. Include every such group. Count duplicate references once and report
the raw number separately. Do not open auxiliary scripts, command logs or
other archive contents.

Use every Windows Sysmon process creation record. Keep provider, channel,
record number, UTC and opaque identity information for linking. Do not
retain raw command lines, accounts, hostnames or paths in the projection.
Use a per-recording alias. Exclude all scenario names, annotation text and
folder labels from reconstruction. Freeze all recordings and predictions
before reading the first answer file.

The three preregistered image associations below are deliberately narrow.
Check a system-directory path and a matching original filename when supplied.
All other images abstain. No parameters or activity descriptions enter the
rule. Starting a utility cannot establish which operation succeeded or even
whether the operator performed the associated task.

| System utility | Candidate context |
|---|---|
| schtasks.exe | [Scheduled task](https://attack.mitre.org/techniques/T1053/005/) |
| reg.exe | [Registry modification](https://attack.mitre.org/techniques/T1112/) |
| bitsadmin.exe | [BITS jobs](https://attack.mitre.org/techniques/T1197/) |

## Evaluation

Compare positive labels to the exact cited record within the appropriate
recording group. Require compatible channel, event code, record number
and exact observed UTC when provided. Use host and process identities to
disambiguate when available. Never substitute a nearest-time match. Reject
ambiguous records for credit. Keep unlinked and unsupported references
visible. A label earns credit only if its specific record is cited by a
resolved finding with the same technique.

Report distinct supported techniques over all externally labeled techniques,
and separately over the three planned associations. Also report counts of
positive references, unique links, correct predictions, mismatches,
abstentions and predictions without a reference. Unlabeled records have
unknown status. Do not infer a false-positive rate from missing labels.
Report non-process labels separately and do not pool with the VANTAGE or
Westminster evaluations. Keep all data and event-level reports outside Git.
