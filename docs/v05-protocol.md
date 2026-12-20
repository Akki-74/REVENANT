# REVENANT v0.5 evaluation protocol

## Population and scope

Use the previously unused S1, S3 and S5 sessions from the
[Westminster catalogue](https://github.com/dx7er/msc-diss-7csef001w/blob/4786502481cb6de52d4b568c73b1281820390902/scenarios/catalogue.md).
Reserve all three together. Development includes the nine sessions seen in
v0.3 and v0.4. The new researcher diaries are independent of REVENANT's
reconstruction, but the sessions share the study VM and clock. No VANTAGE
or cross-study generalization is implied.

| Session | Reference tasks | Question |
|---|---|---|
| S1 | A01 and A10 through A15 | Did Edge and the six installers start during the recorded tasks? |
| S3 | A01 | Did opening Explorer for navigation produce a detectable launch? |
| S5 | A01 | Did opening Explorer to locate a staged file produce a detectable launch? |

Use the unwindowed Security 4688 and Prefetch timeline exports on the last
UTC date with a 4688 record in each session. Map installer basenames to
the six product families from the catalogue, allowing version suffixes
and the shorter names stored by Prefetch. Preserve the observed basenames.
Exclude paths, arguments, user identifiers and unrelated programs. An
existing Explorer or browser process can open a window without creating
a new process. Retain missed tasks and empty projections. Never select
observations by consulting a task timestamp. If a diary differs from the
catalogue, document the discrepancy. Do not invent a missing interval.

## Comparison

Freeze both rules on identical inputs, each with both sources, then each
source removed in turn. Do this for every session before parsing any
diary. Verify the pinned v0.4 sources. Compare the frozen launch-1 rule
to intent-1, which merges duplicate exports, abstains on competing shell
starts of the same application on the same host in one UTC second, and
leaves execution traces without shell evidence unresolved. The five-second
corroboration window is unchanged. Shell parentage supports a candidate
launch and cannot demonstrate deliberate human input.

Use the existing one-to-one inclusive interval scorer without offsets or
additional tolerance. Report matched, missed, extra and unresolved counts,
precision, recall and F1 separately for each rule. Report abstentions even
if precision improves. Exact-second accuracy and technique coverage are
unmeasured. Keep all original CSVs, projected records and diaries outside
Git. A repeat run must reproduce canonical timelines and findings.
