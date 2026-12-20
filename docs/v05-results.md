# REVENANT v0.5 validation

## What changed

The new launch rule made fewer claims when only Prefetch was available.
With both sources present, it made exactly the same 11 scored predictions
as the legacy rule on the three new sessions. Four were extra predictions
against the diary. The new rule did not improve precision on this sample.

## Three independent diaries

The [protocol](v05-protocol.md) was committed at `2167e3b` before downloading
the new sessions. The [study catalogue](https://github.com/dx7er/msc-diss-7csef001w/blob/4786502481cb6de52d4b568c73b1281820390902/scenarios/catalogue.md)
defined the tasks. The importer checked the source bytes and inspected
executable basenames to reconcile truncated and versioned installer names.
All 18 reconstructions were frozen before the first diary was parsed.
Both rules saw the same 147 observations. Each full reconstruction was
repeated without Security and without Prefetch. Scoring used the original
inclusive intervals and matched a finding to at most one task.

| Rule and sources | Matched | Extra | Missed | Unresolved | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| launch-1, both | 7/9 | 4 | 2 | 18 | 63.64% | 77.78% | 70.00% |
| intent-1, both | 7/9 | 4 | 2 | 23 | 63.64% | 77.78% | 70.00% |
| Either rule, Security only | 7/9 | 4 | 2 | 0 | 63.64% | 77.78% | 70.00% |
| launch-1, Prefetch only | 7/9 | 9 | 2 | 0 | 43.75% | 77.78% | 56.00% |
| intent-1, Prefetch only | 0/9 | 0 | 9 | 24 | N/A | 0.00% | 0.00% |

**S1** contained 113 Security and 32 Prefetch records. Both rules found Edge
and all six installer task intervals. One Edge start predates the first task.
WinRAR, VLC and Notepad++ each had two shell starts in a single task interval.
The second start in each pair fell in a different calendar second from the
first. The new same-second ambiguity rule therefore retained both. These
records can reflect actual process starts. The diary does not establish
that the user deliberately opened each installer twice.

**S3 and S5** each had one Explorer process observation and zero matching
Prefetch rows. Both rules missed the recorded window opening in each session.
An existing Explorer process can serve a window. Neither case was discarded.
Zero predictions give undefined precision, and abstentions are excluded from
the precision denominator. With Security withheld, all nine tasks were missed
by intent-1. This is the cost of leaving execution-only evidence unresolved.

All 34 current-rule findings and their 158 support or conflict references
resolved to frozen observations. The [expected hashes](../validation/v05/paired.json)
cover both rules, all source omissions and the three projected diaries.
The sessions share the same Westminster study VM and clock. Nine labels are
too few for field accuracy claims. Their intervals cannot measure exact seconds.

**Development comparison.** The earlier S8/S9 sessions informed the rule.
On those already inspected records the new rule retained three matches and
reduced extra predictions from four to one, with unresolved findings rising
from 15 to 20. Those results were excluded from the table.

## Separate external timeline

The [Studiawan et al. dataset](https://zenodo.org/records/15493424) supplies
a separate Windows 11 scenario. The importer fetches just the compressed
member for the full scenario 1 Plaso timeline, checks the compressed and
uncompressed hashes and processes all 2,233,799 rows. It selects only Edge,
Command Prompt, Explorer, Firefox Installer and Firefox creation or execution
records. The projection contains 41 Prefetch observations and zero matching
Security 4688 records. All 41 remain unresolved. Their 41 citations were
verified. Published summaries derived from the timeline cannot independently
establish user intent, so the run has no accuracy score.

## Separate controlled repeat

The [existing loopback workload](v04-protocol.md) was collected again into
a fresh directory. Client timestamps were recorded separately from server
accepts and file metadata. The four sessions each had 36 reference actions.

| Workload | Matches | Same UTC second | Recovery |
|---|---:|---:|---:|
| Steady | 36 | 35 | 97.22% |
| Burst | 36 | 36 | 100.00% |
| Bulk | 36 | 36 | 100.00% |
| Delayed acknowledgement | 36 | 31 | 86.11% |
| All | 144 | 138 | 95.83% |

79 of 80 connections and 59 of 64 saves were placed in the same second.
All 16 connection-only controls remained unresolved for file completion.
All 144 actions matched within the two-whole-second tolerance. Removing disk
evidence lost the 64 saves. Removing network evidence lost 80 connections.
The 95% timing target was exceeded on this controlled repeat only. The
two endpoints share a single machine and clock. Timing varies on recapture.
The [saved measurements](../validation/v05/lab.json) describe this capture.

## Release checks and limits

Run the [commands](cli.md#reproduce-v05) from a clean checkout. The release
check compares both canonical demo hashes across two runs, verifies the
five matches and ten citations, and confirms that removing server disk
evidence leaves the file save unresolved. It checks tracked filenames for
raw and private material. Review the content of proposed additions separately.

No VANTAGE export was supplied. The new memory projections and changing
address assignments have synthetic test coverage. No benchmark supplied
independent technique labels, so ATT&CK coverage is N/A. A future evaluation
of launch intent needs independently recorded window or interaction events
and a new participant or host population.
