# REVENANT v0.4 evaluation protocol

The [fixed plan](../src/revenant/protocol.json) identifies the v0.3 rule and scorer files by their SHA-256 digests after LF normalization. Freeze this plan before inspecting the new exports or running the workloads. Do not tune the rules, offsets, source windows, or session selection on the results. Preserve completed captures and report omissions or failures. Repeatability means reconstructing the same evidence, since a new capture will have different times.

## Unused application sessions

The [study catalogue](https://github.com/dx7er/msc-diss-7csef001w/blob/4786502481cb6de52d4b568c73b1281820390902/scenarios/catalogue.md#L331-L349) specifies explicit application starts in S8 (A01 and A05) and S9 (A01). Those three tasks are the complete evaluation scope. Only process creation and Prefetch execution metadata for the specified application basenames enter the reconstruction. Use the v0.3 latest-day filter, including background activity, and the same leave-one-source-out comparisons. No commands, browsing details, or artifact verdicts enter the projected data. The same study baseline limits generalization. Score inclusive intervals separately from the seven development sessions. Report any overprediction against the launch diary.

## Controlled point timestamps

Capture four new loopback sessions on one machine. Each uses 20 fresh connections with randomly ordered operations, including 16 successful file writes and four connection-only controls. The planned population is 80 connections and 64 saves. Vary payload size, pacing and acknowledgement delay as specified in the plan. Unique opaque filenames simplify identity matching. Do not synchronize with UTC second boundaries. Use fresh files and no private content. No clock correction applies.

Record actual client connection completion and verified write acknowledgements in a separate reference stream. Reconstruct from server accept times and closed-file observations only. File modification time is a proxy for write time. Acknowledgement follows completion and can cross a UTC second boundary. Control connections should produce no confirmed saves. Count any false save on those controls separately from unresolved findings.

Reconstruct all full and reduced cases before opening any reference stream for scoring. Refuse a partial experiment. Keep the first complete capture and disclose any prior failures. Score exact UTC calendar seconds first, then apply the existing two-whole-second matching tolerance. Report precision, recall, F1, same-second recovery over all reference actions, unresolved counts and false saves on controls. Include single-source comparisons.

These are prospective controlled measurements of local file activity. They share one clock, two local process roles, and known workload structure. They cannot establish field performance or application launch accuracy. Do not pool these results with the Westminster interval benchmark.
