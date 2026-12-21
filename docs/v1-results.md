# REVENANT v1.0 RC1 validation

## Application launches

The 12 previously examined [Westminster](westminster.md) sessions contain
36 in-scope diary intervals. The same 34 action IDs matched under both rules.
No action was lost or gained. The grouping reduced extra predictions in S1
by three. This result informed the design and cannot predict performance
on new hosts.

| Rule | Matched | Extra | Missed | Unresolved | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| intent-1 | 34/36 | 5 | 2 | 59 | 87.18% | 94.44% | 90.67% |
| episode-1 | 34/36 | 2 | 2 | 59 | 94.44% | 94.44% | 94.44% |
| episode-1 without Prefetch | 34/36 | 2 | 2 | 3 | 94.44% | 94.44% | 94.44% |
| episode-1 without Security | 0/36 | 0 | 36 | 79 | N/A | 0% | 0% |

Each row below shows a session or identical repeated sessions. Counts for
repeated sessions are **per run**. Unresolved findings stay outside precision.

| Session | Matches / labels | Extra with intent-1 | Extra with episode-1 | Unresolved with episode-1 |
|---|---:|---:|---:|---:|
| S1 | 7/7 | 4 | 1 | 23 |
| S2 | 18/18 | 0 | 0 | 16 |
| S3 | 0/1 | 0 | 0 | 0 |
| S4 runs 1, 2, 3 | 1/1 each | 0 | 0 | 0 |
| S5 | 0/1 | 0 | 0 | 0 |
| S7 runs 1, 2, 3 | 1/1 each | 0 | 0 | 0 |
| S8 | 2/2 | 1 | 1 | 5 |
| S9 | 1/1 | 0 | 0 | 15 |

In S1, the WinRAR, VLC and Notepad++ installers each had two shell starts
roughly 1.56, 1.64 and 2.18 seconds apart, respectively. The new rule
groups resolved candidates with the same host, program and recorded parent
for up to three seconds from the first start. The window never slides.
It retains all citations, including both starts. Two deliberate launches can
also occur that close together. For that reason the rule remains opt-in.

Both rules missed Explorer window openings in S3 and S5. An existing process
can serve a new window. Removing Security leaves execution traces with
insufficient support for a user launch. The new rule then abstains on all
79 findings and misses every labeled action.

The runner froze all 72 reconstructions before opening the first diary in
this replay. Both rules used identical timelines and label files. The audit
resolved all 1,754 citations across 432 findings, counting recurring evidence
again in each variant. The 12 full episode runs accounted for 95 findings
and 717 citations. [Saved fingerprints](../validation/v1/retrospective.json)
cover the report and, by session, the diary and six pairs of canonical
timeline and findings hashes.

## Two additional sessions

The [workstation and power study](transition-study.md) uses two additional
event exports with separate guest diaries. We reviewed the researcher's notes
before the comparison. Both runs were frozen before the importer parsed the
diary CSVs. No clock offsets or extra tolerance were applied.

| Session | Matched | Extra | Missed | Verified citations |
|---|---:|---:|---:|---:|
| S6 lock and unlock | 0/2 | 4 | 2 | 4/4 |
| S10 power request and OS start | 1/2 | 3 | 1 | 4/4 |

In S6 the closest lock record was 5.48 seconds after its interval ended.
The closest unlock record was 36.36 seconds before its interval began. In
S10 a power request matched the shutdown interval. The later OS start was
about 265 seconds before the power-on interval. A guest OS timestamp cannot
establish when the host supplied power. All in-scope events from the last
logged day count, including setup and teardown. An extra prediction can
therefore be a real state transition outside a diary task. The [replay
results](../validation/v1/lifecycle.json) retain these misses and the source
and output hashes.

## What remains unmeasured

These Windows intervals do not establish exact-second accuracy. The previous
[single-machine timing experiment](v05-results.md) is a separate control.
The target of 100 labeled actions across multiple fresh held-out cases
remains open. The two additional sessions share the original VM study.

The [field comparison](field-study.md) needs a sanitized, observed VANTAGE
file-sharing session on two distinct hosts and a separate action diary.
The available VANTAGE runs were marked synthetic and excluded. The field
tests use synthetic examples. The Westminster studies supply no ATT&CK
labels. The [separate external validation](external-validation.md) measures
technique agreement on RulePilot and abstention on UWF-ZeekData24.

Follow the [reproduction instructions](cli.md#reproduce-v10-rc1) to run
these studies or the bundled offline release check.
