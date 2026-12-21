# REVENANT

REVENANT reconstructs activity across Windows hosts from structured event, memory, network, and disk records. It runs locally. The 3D case viewer, investigation workspace, and command line all read the same reconstruction.

## Explore v1.0 RC1

Open the [launch comparison](http://127.0.0.1:8775/?case=s1#workspace?view=Evaluation) after [starting the local dashboard](docs/cli.md#reproduce-v10-rc1). The experimental `episode-1` rule matched the same **34 of 36** labeled actions as `intent-1` on 12 previously examined sessions. Extra predictions fell from five to two. The default remains `intent-1`.

Two additional Windows sessions exposed timing gaps. Neither workstation transition matched its diary interval. The shutdown request matched, while the OS start fell outside the power-on interval. See the [results and limitations](docs/v1-results.md) for per-session scores and reproducibility checks.

The [external ATT&CK validation](docs/external-validation.md) matched 18 of 51 process labels and covered 3 of 13 reference techniques on controlled Windows data. A separate network-only control abstained on all 592 labeled flow and technique pairs. The [field study guide](docs/field-study.md) covers the remaining comparison on observed VANTAGE hosts.

## Explore v0.5

The [paired evaluation](http://127.0.0.1:8772/?case=s1#workspace?view=Evaluation) compares two launch rules on three previously unused Windows sessions. Both matched 7 of 9 recorded tasks with 4 extra predictions. The new rule leaves Prefetch-only executions and competing shell starts in the same UTC second unresolved. A shell start alone cannot prove user intent.

The [independent Plaso timeline](http://127.0.0.1:8773/#workspace?view=Findings) has 41 unresolved execution traces and no independent accuracy score. A [fresh controlled timing run](http://127.0.0.1:8774/?case=delayed#workspace?view=Evaluation) recovered 138 of 144 actions in the same UTC second. The three evaluations use different evidence and remain separate.

Read the [results and limits](docs/v05-results.md) or [reproduce v0.5](docs/cli.md#reproduce-v05). Use `revenant review` to audit citations, recorded transfers and scores. The [input guide](docs/inputs.md) covers structured memory projections, disk inventory and time-qualified flow aliases.

## Explore v0.4

REVENANT applies the frozen v0.3 rules to two separate evaluations. The [predeclared protocol](docs/v04-protocol.md) fixes the application tasks, workload settings and rule hashes. The [results and reproduction guide](docs/v04-results.md) covers both.

| Dashboard | What it measures | First result |
|---|---|---|
| [Westminster holdout](http://127.0.0.1:8770/?case=s8#workspace?view=Evaluation) | Launch predictions against three independent action intervals in two unused study sessions | 3 matches from 7 predictions, 42.86% precision |
| [Controlled loopback](http://127.0.0.1:8771/?case=delayed#workspace?view=Evaluation) | Same-second recovery against client timestamps for 80 connections and 64 saves | 139/144 in the same UTC second, 96.53% recovery |

The Westminster result reveals overprediction outside the logged task intervals. The local result measures timing under controlled conditions on one machine. Each dashboard has its own population and evidence.

## Run the v0.3 independent benchmark

Open the [3D overview](http://127.0.0.1:8769/) or [evaluation workspace](http://127.0.0.1:8769/?case=s2#workspace?view=Evaluation). Use **Switch case** to explore seven Windows 11 sessions. The [Westminster study](docs/westminster.md) supplies full Security and Prefetch exports plus separate, researcher-recorded action intervals. The benchmark freezes all 21 reconstructions before it reads any action diary.

The prepared library has 168 observations and 24 in-scope application launches. All 24 scored predictions matched a reference interval. Eleven additional Chrome traces remain unresolved and are excluded from precision. With Security withheld, the Prefetch-only run produced two false positives. The source study used one VM baseline and a shared clock. These results apply to this development sample. Exact-second accuracy and performance on held-out sessions remain unmeasured.

For a fresh checkout, follow the [installation steps](docs/cli.md#install-and-test) and [benchmark instructions](docs/cli.md#benchmark-the-westminster-sessions). Reopen the prepared library from PowerShell with the following command.

```powershell
.\.venv\Scripts\revenant.exe serve --library runs/v03 --port 8769
```

## Explore the v0.2 public cases

Open the [3D case library](http://127.0.0.1:8768/) or the [Windows channel comparison](http://127.0.0.1:8768/?case=windows#workspace?view=Evaluation). Use **Switch case** to move between Windows process logs, NTFS metadata, a Zeek capture excerpt and a Volatility process list. The four samples come from different systems and stay in separate cases.

The prepared library contains **810 observations**. All 511 Sysmon process events paired uniquely with Windows Security records within two seconds. Of those, 498 shared a UTC second. Expand the 13 remaining pairs under **Evaluation** to inspect timing differences. The comparison measures agreement between two logs. Independent reconstruction accuracy remains unmeasured.

Start the prepared library from PowerShell at the project root.

```powershell
.\.venv\Scripts\revenant.exe serve --library runs/v02 --port 8768
```

For a fresh checkout, follow the [installation steps](docs/cli.md#install-and-test) and [public import instructions](docs/public-data.md). The import needs explicit download permission through the CLI flag on its first run. Subsequent runs can reuse the verified cache offline.

## Open the synthetic demo

If the local server is running, open [the 3D case](http://127.0.0.1:8767/) or go directly to [the investigation workspace](http://127.0.0.1:8767/#workspace). To start it again from this workspace, run the following in PowerShell.

```powershell
.\.venv\Scripts\revenant.exe serve --run runs/explorer/full --port 8767
```

The server listens on loopback. Stop it with Ctrl+C. A fresh checkout needs the [setup instructions](docs/cli.md#install-and-test) and a new run before serving.

```powershell
.\.venv\Scripts\revenant.exe experiment --case fixtures/demo/manifest.json --truth validation/demo/actions.csv --out runs/explorer
.\.venv\Scripts\revenant.exe verify --run runs/explorer/full
.\.venv\Scripts\revenant.exe serve --run runs/explorer/full --port 8767
```

Choose a new output directory for each experiment. The application refuses to replace previous runs.

## Investigate the file save

1. Drag the circuit boards to rotate the model. Select **Disk** and **Inspect records** to see the server's five observations. The four boards represent evidence families. Their placement is illustrative.
2. Return via the REVENANT logo. Choose **Replay case** or select **File save** in the timeline. The illuminated layers identify the sources cited by that finding. The arrow keys step between findings or layers. Escape returns to the overview.
3. Open the supporting records. The two server write entries refer to the same action. Compare their original times with the two-second correction and follow the citations to the matching workstation request and network connection.
4. Open **Evaluation** to compare the complete case with four runs that omit one source each. With disk evidence withheld, the save remains unresolved. With memory withheld, the process start loses corroboration.

The replay uses a fixed reading interval. The timestamps show the original chronology. Stop motion with the control below the model. A software projection is available without WebGL 2. The standard workspace works independently of the 3D scene.

## Reproduce the results

The synthetic case contains **17 observations and five labeled actions**. The complete reconstruction matches all five in the same UTC second. This is a development fixture. Accuracy on independently labeled VANTAGE sessions and ATT&CK coverage remain unmeasured.

| Resource | Purpose |
|---|---|
| [Command guide](docs/cli.md) | Install, test, run, verify, score, and export |
| [Input guide](docs/inputs.md) | Prepare a manifest and CSV or JSONL records |
| [Demo manifest](fixtures/demo/manifest.json) | Review evidence identity, size, time correction, and input hashes |
| [Canonical hashes](fixtures/demo/expected.json) | Check timeline and finding reproducibility |
| [Answer key](validation/demo/actions.csv) | Score frozen predictions independently |
| [PRD](PRD.md) and [implementation plan](IMPLEMENTATION_PLAN.md) | Review scope and acceptance criteria |

## Current limits

Public imports use pinned exports and bounded EVTX and NTFS samples. Custom cases use structured exports that fit in memory. Correlation requires normalized event kinds and consistent host and object identities. The tool does not acquire live data or parse whole disk or memory images.

Keep private data under `cases/` and derived artifacts under `runs/`. Both are ignored by Git. The custody log chains declared prior transfers with local receipt, verification and analysis. Preserve original collection and transfer records separately. Only open runs and manifests from trusted sources. Checksums detect changes relative to a known manifest and do not establish who supplied it.
