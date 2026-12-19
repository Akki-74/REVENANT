# Westminster Windows 11 application launches

REVENANT uses seven sessions from [Syed Muhammad Saqlain Abbas’s Windows 11 study](https://github.com/dx7er/msc-diss-7csef001w/tree/4786502481cb6de52d4b568c73b1281820390902). The researcher performed scripted activities in a controlled virtual machine and recorded when each task started and ended. REVENANT compares application launches reconstructed from two Windows artifacts against that separate action diary.

## Which actions count

The benchmark covers 24 launch intervals. Each repeated run has its own evidence and diary.

| Scenario | Sessions | Actions in scope |
|---|---:|---|
| [2 · Application execution](https://github.com/dx7er/msc-diss-7csef001w/tree/4786502481cb6de52d4b568c73b1281820390902/scenarios/scenario_2) | 1 | A01–A06 cover Notepad, Calculator, Chrome, WinRAR, VLC and Notepad++, respectively. Three launches per application give 18 intervals. |
| [4 · Portable application](https://github.com/dx7er/msc-diss-7csef001w/tree/4786502481cb6de52d4b568c73b1281820390902/scenarios/scenario_4) | 3 | A04 covers one HelloWorld launch per run. USB attachment and folder browsing are outside scope. |
| [7 · Save As](https://github.com/dx7er/msc-diss-7csef001w/tree/4786502481cb6de52d4b568c73b1281820390902/scenarios/scenario_7) | 3 | A01 covers one Notepad++ launch per run. Editing, saving and viewing the document are outside scope. |

## How the evidence is selected

The [importer](../src/revenant/datasets/westminster.py) reads the full EvtxECmd event export and finds the most recent UTC calendar date containing Windows Security process creation events (ID 4688). It determines that date before filtering for the selected applications. It then takes matching process creation records and execution times from the full PECmd Prefetch timeline for the same date. The date and application selection stay fixed when either evidence source is withheld for comparison.

Security records describe process creation and include parent process information. Prefetch supplies a separate execution trace with second-level precision. Both sources use executable basenames, with `CalculatorApp.exe` and `calc.exe` grouped as Calculator. A child process or a background execution can also leave traces. A single record cannot establish that a person deliberately launched an application.

The importer excludes the study’s per-action filtered CSVs and analyst verdicts. Those files already incorporate the researcher's knowledge of task boundaries. The [source manifest](../src/revenant/datasets/westminster.json) pins the upstream paths and SHA-256 digests for the evidence exports and diaries. The original event logs and Prefetch binaries remain with the researcher.

## What the labels establish

After reconstruction is frozen, REVENANT pairs the selected `start` and `end` entries from each session’s `evaluation/ground_truth.csv`. These boundaries describe an interval during which the researcher performed the action. They do not identify an exact launch second. Matching uses the recorded interval, including its endpoints, with no added tolerance. When the diary supplies finer precision than a microsecond, the importer rounds the start up and the end down to avoid extending the interval.

The researcher recorded labels independently of the forensic artifacts. The diary and both evidence sources share the guest clock, so their agreement cannot establish the accuracy of that clock. The sessions also reuse a common VM baseline. The scenarios and target applications were known during development. Treat this as a controlled benchmark with no held-out test set. Its scope does not extend to other applications, users or environments.

## What the benchmark found

The [launch rule](../src/revenant/launches.py) treats a matching process created by Explorer or the shell host as a launch candidate. A Prefetch entry within five seconds can support the nearest unique candidate on the same host for the same program. Equal distances remain unresolved. For Prefetch entries with no shell candidate, a nearby child or other process provides an alternative explanation. Otherwise the first execution in each five-second group anchors a single-source candidate. The grouping window never extends with later entries.

Every full and reduced reconstruction finishes before the benchmark opens the first diary. The five-second rule above joins evidence only. The scorer separately requires a one-to-one match inside the recorded interval with the same action, program and host.

| Inputs | Matched / labels | Scored predictions | False positives | Unresolved | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Security and Prefetch | 24/24 | 24 | 0 | 11 | 100% | 100% | 100% |
| Security only | 24/24 | 24 | 0 | 0 | 100% | 100% | 100% |
| Prefetch only | 24/24 | 26 | 2 | 0 | 92.31% | 100% | 96% |

All 24 scored launches had citations from both sources. Eleven Chrome traces could also be explained by child processes. They remain visible as unresolved findings and do not enter the prediction count. Security alone recovered the same 24 labels. Adding Prefetch supplied corroboration without increasing measured recall. The diary intervals ranged from about 17 to 85 seconds, so even a match gives limited information about exact timing.

Precision uses matched actions divided by scored predictions. Recall uses matched actions divided by reference actions. F1 is twice the number of matches divided by the sum of those two denominators. REVENANT pools counts across sessions. Scenario 2 contributes 18 of the 24 labels, so the pooled rates mainly reflect that session. Follow the [reproduction steps](cli.md#benchmark-the-westminster-sessions) to repeat the comparison.

## Attribution

Abbas, S. M. S. (2026). *Correlating Windows Artifacts Evidence to Reconstruct User Activity: A Forensic Analysis of Prefetch, Event Logs and ShellBags*. MSc dissertation, University of Westminster. REVENANT uses published CSV exports and action diaries from the [companion repository at revision 4786502](https://github.com/dx7er/msc-diss-7csef001w/tree/4786502481cb6de52d4b568c73b1281820390902). The [upstream license](https://github.com/dx7er/msc-diss-7csef001w/blob/4786502481cb6de52d4b568c73b1281820390902/LICENSE.md) describes the terms for the study’s code and written material.
