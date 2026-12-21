# External ATT&CK validation

**The Windows comparison found at least one exact match for 3 of 13
reference techniques (23.08%).** The network-only check confirmed none
of its three techniques. The studies measure different things and use
different records. Neither supplies the two-host VANTAGE action diary.

## RulePilot Windows recordings

The [RulePilot dataset](https://sites.google.com/view/rulepilot/dataset)
contains recorded telemetry from controlled tests. The study authors
identified positive log records independently of REVENANT. Their
[collection method](https://arxiv.org/pdf/2511.12224#page=7) uses a Windows
VM. The public example and technique names were visible when the three
associations were chosen. The comparison tests agreement with external
labels, without an independent measurement of action time.

1. Commit `0c53a3f` fixed the [scope and associations](rulepilot-protocol.md).
2. Commit `22698f2` recorded the [frozen outputs](../validation/v1/rulepilot-frozen.json)
   before opening the answer files. The importer scanned 233,065 records
   in 14 EVTX exports, retained 4,029 Sysmon process starts and produced
   45 candidate assignments. It withheld raw command lines and account names.
3. The [scorer](../src/revenant/datasets/rulepilot_score.py) checked the
   frozen findings, timelines and mapping, then opened the 13 answer files.
   Every credited reference matched its recording group, channel, provider,
   event type, record number, host, UTC timestamp, process ID, process GUID
   and image identity. Record numbers and timestamps alone earn no credit.

The archive contains 99 positive entries. Three are repeated references.
Of 96 unique records, 45 describe other event types. All **51 process
references** resolved to exactly one cited record. REVENANT agreed on
**18/51 (35.29%)**, assigned a different technique on **7/51**, and
abstained on **26/51**. Another 20 candidate assignments had no linked
positive label. Their correctness is unknown. The data do not establish
a false-positive rate.

| Reference | Process labels | Agreed | Different | Abstained | Other events |
|---|---:|---:|---:|---:|---:|
| T1021.002 | 4 | 0 | 0 | 4 | 1 |
| T1041 | 0 | 0 | 0 | 0 | 3 |
| T1053.005 | 6 | 5 | 1 | 0 | 9 |
| T1055.012 | 2 | 0 | 0 | 2 | 8 |
| T1071.001 | 1 | 0 | 0 | 1 | 5 |
| T1112 | 7 | 7 | 0 | 0 | 7 |
| T1195 | 1 | 0 | 1 | 0 | 0 |
| T1197 | 8 | 6 | 0 | 2 | 1 |
| T1490 | 17 | 0 | 5 | 12 | 1 |
| T1555 | 3 | 0 | 0 | 3 | 4 |
| T1557.001 | 0 | 0 | 0 | 0 | 1 |
| T1592.001 | 0 | 0 | 0 | 0 | 1 |
| T1615 | 2 | 0 | 0 | 2 | 4 |

Each of the three predeclared associations had at least one agreement.
Even in that subset, 3 of 21 process references lacked a correct prediction.
The ten other reference techniques had no agreement. Three had no process
labels at all. Utility starts alone cannot establish the operation or
intent. The [published counts](../validation/v1/rulepilot-results.json)
include both denominators and hashes of the answer files and local audit.

## UWF-ZeekData24 network control

We selected three [public flow partitions](https://datasets.uwf.edu/data/UWF-ZeekData24/csv/)
with known numeric technique labels. The [authors' method](https://www.mdpi.com/2306-5729/10/5/59)
correlates mission logs with network observations using a one-minute time
allowance, addresses and ports. The study stores its external labels in
the same files as the observations. REVENANT projected only time, endpoint
aliases, an opaque flow identifier and source location. All three runs were
frozen before the scorer used the label columns.

| Reference | Unique flow and technique pairs | Confirmed | Abstained |
|---|---:|---:|---:|
| T1048 | 23 | 0 | 23 |
| T1078 | 326 | 0 | 326 |
| T1190 | 243 | 0 | 243 |

The 910 rows represented 873 unique flow IDs. There were 37 overlapping
IDs and 318 rows marked `Duplicate`, which supplied no positive technique.
Of 591 positively labeled flows, one carried two labels, giving 592
unique flow and technique pairs. The [network control](../validation/v1/uwf.json)
used no mapping by design. All 592 pairs received no assignment. This
checks that network contact alone does not trigger attribution. These flows
cannot count toward the target of 100 independently timed user actions.

## Reproduction and audit

Follow the [Windows setup guide](cli.md#install-and-test). On a fresh
machine, obtain the test log ZIP from the [dataset page](https://sites.google.com/view/rulepilot/dataset)
and place it under the ignored `cases` directory. Leave the ZIP intact.
The importer checks [its size and SHA-256](../src/revenant/datasets/rulepilot.json)
and reads only the allowlisted members in memory. If the digest-named ZIP
is already present in `cases/source-cache`, omit both `--archive` arguments.
The UWF importer uses `--download` only to populate missing cached inputs.

```powershell
$rv = '.\.venv\Scripts\revenant.exe'
$zip = '.\cases\Simulated-Atomic-Test-with-Ground-Truth.zip'
& $rv rulepilot --archive $zip --out runs/windows-frozen
& $rv rulepilot-score --archive $zip --frozen runs/windows-frozen --out runs/windows-checked
& $rv uwf --download --out runs/flows-checked
```

Use fresh output folders. Open `runs/windows-checked/matrix.md` to follow a
reference through to its finding and original event number. The answer
positions are one-based within each technique's file. The machine-readable
links are in `links.json`. The three flow partitions have separate
`references.jsonl` and `review.md` files. The reviews cover record citations.
Their action-timing scores remain unset. The external scores are in each
study's `results.json`.

## VANTAGE field status

The available project inventory contains five synthetic runs and no observed
two-host capture paired with a separate action diary. The controlled captures
on one machine and the two public datasets above cannot measure VANTAGE
file-sharing recovery. See the [field study input guide](field-study.md) for
the client Windows export, server disk export, acquisition notes and
independently recorded actions needed to run that comparison.
