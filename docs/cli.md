# Running REVENANT on Windows

Use PowerShell from the repository root. The demo reconstructs a synthetic document save from WS01 to FS01. Its four evidence files and separate answer key are included. No VANTAGE connection is required.

## Install and test

Use Python 3.11 or newer. The reference run used Python 3.11.6, Node.js 26.7.0, and npm 11.19.0. Node and npm are needed only for the dashboard and its tests. The initial install needs access to the package registries or a populated cache.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.lock
.\.venv\Scripts\python.exe -m pip install --no-build-isolation -e .
.\.venv\Scripts\python.exe -m revenant --version
.\.venv\Scripts\python.exe -m pytest -q
```

Use the local interpreter directly. There is no need to activate the environment or change PowerShell execution policy. When upgrading from v0.1, reuse the virtual environment and run both install commands again to add the EVTX and NTFS parsers.

```powershell
Push-Location .\web
try {
    npm.cmd ci
    npm.cmd test
    npm.cmd run build
} finally {
    Pop-Location
}
```

The build writes `web/dist`. Rebuild after editing the dashboard. The CLI can reconstruct, verify, score, and export cases without this directory.

## Reproduce v1.0 RC1

Start from a checkout with the dependencies installed above. The two study
commands fetch only pinned CSVs into `cases/source-cache` when `--download`
is present. Omit the flag to replay offline. Choose a fresh output path for
each build. Keep the generated reports private.

```powershell
$rv = '.\.venv\Scripts\revenant.exe'
.\.venv\Scripts\python.exe tools/verify_release.py
& $rv benchmark --retrospective --download --out runs/v1-retrospective
& $rv lifecycle --download --out runs/v1-lifecycle
& $rv review --run runs/v1-retrospective/s1/run --truth runs/v1-retrospective/s1/actions.csv --out runs/v1-retrospective/s1-review.md
& $rv serve --library runs/v1-retrospective --port 8775
```

Open the [S1 comparison](http://127.0.0.1:8775/?case=s1#workspace?view=Evaluation).
Use **Switch case** to inspect the other sessions. Stop the server with
Ctrl+C. To inspect one of the two additional Windows sessions, use
`& $rv serve --run runs/v1-lifecycle/s10/run --port 8775` or open the
generated `s6/review.md` and `s10/review.md` files.

For a separate case, `run` and `experiment` accept `--launch-rule episode-1`.
They default to `intent-1`. See the [results](v1-results.md) for limitations
and the [field guide](field-study.md) for `field-study` and `--mapping`.

See [external validation](external-validation.md#reproduction-and-audit) for
the `rulepilot`, `rulepilot-score` and `uwf` commands and the linked audit matrix.

## Reproduce v0.5

After installation, run the offline demo check. The next two commands
populate the ignored source cache with three Westminster sessions and
one external Plaso timeline. Remove `--download` to reuse verified files
offline. Use new output paths for each invocation.

```powershell
.\.venv\Scripts\python.exe tools/verify_release.py
.\.venv\Scripts\revenant.exe benchmark --paired --download --out runs/paired-new
.\.venv\Scripts\revenant.exe transfer --download --out runs/transfer-new
.\.venv\Scripts\revenant.exe review --run runs/paired-new/s1/run --truth runs/paired-new/s1/actions.csv --out runs/paired-new/s1-report.md
.\.venv\Scripts\revenant.exe review --run runs/transfer-new/run --out runs/transfer-new/review.md
```

`review` checks the latest saved evaluation, custody history and evidence
citations. Specify `--truth` to verify the answer-key digest and recompute
the full-run score. This also adds a technique matrix when the original
key contains technique labels. Keep the output file outside the frozen
run. For an unscored investigation, omit `--truth`.

The independent comparison freezes both launch rules before opening the
diaries. The current rule lives under each session's `run/`, and the
earlier rule lives under `baseline/run/`. Each has a separate pair of
source omissions. `run` and `experiment` default to `--launch-rule intent-1`.
Supply `--launch-rule launch-1` for the previous behavior. Existing
development and v0.4 benchmark commands retain their original rules.

To collect a fresh set of local timing references, run the following commands.
The client and server use only loopback on the same machine.

```powershell
.\.venv\Scripts\revenant.exe collect-lab --out cases/repeat-new
.\.venv\Scripts\revenant.exe lab --capture cases/repeat-new --out runs/lab-new
```

Use separate PowerShell windows for the read-only dashboards. On the
prepared machine, substitute `runs/v05-paired`, `runs/v05-transfer` and
`runs/v05-lab` for the new output folders. Stop a foreground server with Ctrl+C.

```powershell
.\.venv\Scripts\revenant.exe serve --library runs/paired-new --port 8772
.\.venv\Scripts\revenant.exe serve --run runs/transfer-new/run --port 8773
.\.venv\Scripts\revenant.exe serve --library runs/lab-new --port 8774
```

See [v0.5 results](v05-results.md) for measured outcomes. After populating
the public cache, run `python -m pytest tests/test_v05_replay.py tests/test_transfer.py`
with the project interpreter. The lab replay test requires the original
local `cases/v05-repeat` capture, which is excluded from Git.

## Evaluate new sessions in v0.4

See [v0.4 results and commands](v04-results.md) for the separate `benchmark --holdout`, `collect-lab` and `lab` workflows. The seven-session development benchmark below remains unchanged.

## Benchmark the Westminster sessions

The [study guide](westminster.md) explains the source selection, logger and limits. On a fresh installation, the first command downloads 21 pinned CSV files, approximately 241 MB in total, into the ignored `cases/source-cache` directory. The default behavior without `--download` is offline. Each import needs a new output directory.

```powershell
.\.venv\Scripts\revenant.exe benchmark --download --out runs/v03
.\.venv\Scripts\revenant.exe serve --library runs/v03 --port 8769
```

Open the [evaluation workspace](http://127.0.0.1:8769/?case=s2#workspace?view=Evaluation) to follow a matched launch to its Security and Prefetch records. Expand **Compare source omissions across sessions** to check the aggregate results or select **Export results** to download the JSON report. The dashboard binds to loopback. Stop it with Ctrl+C.

The default benchmark includes `s2`, `s4-r1` through `s4-r3`, and `s7-r1` through `s7-r3`. Repeat `--session` to select a subset. For example, after populating the cache, use the following offline commands.

```powershell
.\.venv\Scripts\revenant.exe benchmark --session s2 --session s7-r1 --out runs/v03-subset
Get-Content runs/v03-subset/benchmark.md
.\.venv\Scripts\revenant.exe verify --run runs/v03-subset/s2/run
.\.venv\Scripts\python.exe -m pytest -q tests/test_study.py tests/test_westminster.py
```

Each session stores sanitized inputs under `evidence/`, full predictions under `run/`, reduced runs under `without-windows/` and `without-disk/`, and a separate `actions.csv`. The library verifies results against the frozen runs, labels and catalog before serving. The [expected counts and hashes](../validation/westminster/expected.json) cover the seven-session rebuild. Tests requiring the original CSVs skip when those files are absent.

For custom cases, adding an `end_utc` column to the reference CSV makes every row an inclusive interval. Both bounds need a UTC offset, seconds and at most six fractional digits. Use `utc` for the start. Intervals for the same action, host, peer and object must be disjoint. The scorer uses the earliest matching prediction and breaks ties by finding ID. No extra time tolerance applies. Unmatched predictions count as false positives. Reference CSVs without `end_utc` retain point scoring.

## Import public cases

See the [public data guide](public-data.md) for the source selection, assumptions, and reproduction checks. Run the first command once in a new checkout. Use the second command whenever you want to reopen the prepared library.

```powershell
.\.venv\Scripts\revenant.exe public --out runs/v02 --download
.\.venv\Scripts\revenant.exe serve --library runs/v02 --port 8768
```

Open [the public library](http://127.0.0.1:8768/) and select **Switch case**. Stop the local server with Ctrl+C.

## Run the complete synthetic experiment

Use a fresh output path for each experiment. The following commands use `runs/review-01` so an existing `runs/demo` is left intact. Change the suffix on repeat runs.

```powershell
$caseFile = '.\fixtures\demo\manifest.json'
$truth = '.\validation\demo\actions.csv'
$experiment = '.\runs\review-01'
.\.venv\Scripts\python.exe -m revenant experiment --case $caseFile --truth $truth --out $experiment
.\.venv\Scripts\python.exe -m revenant verify --run "$experiment\full"
Get-Content -Encoding UTF8 -LiteralPath "$experiment\comparison.md"
Get-Content -Encoding UTF8 -LiteralPath "$experiment\full\summary.md"
```

`experiment` builds a full run, then four runs named `without-disk`, `without-memory`, `without-network`, and `without-windows`. Only after reconstruction does it read the [reference actions](../validation/demo/actions.csv). Each variant excludes one entire source family. Compare the individual summaries to see why a finding changed.

To view the verified baseline and its latest evaluation, start the local server in the same shell.

```powershell
.\.venv\Scripts\python.exe -m revenant serve --run "$experiment\full" --port 8000
```

Open [the dashboard](http://127.0.0.1:8000/) in a browser. The read-only server binds to loopback. Press Ctrl+C to stop it. If the port is busy, choose another port in the command and browser address.

## Verify reproducibility

`verify` checks the run manifest checksum and each frozen output against that manifest. For a separate check against the [published demo hashes](../fixtures/demo/expected.json), run the following after the experiment.

```powershell
$expected = Get-Content -Raw -LiteralPath .\fixtures\demo\expected.json | ConvertFrom-Json
foreach ($file in 'timeline.csv', 'findings.json') {
    $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath "$experiment\full\$file").Hash.ToLowerInvariant()
    if ($hash -ne $expected.$file) { throw "Unexpected SHA-256 for $file" }
    Write-Output "$hash  $file"
}
```

The expected full-case SHA-256 values for the bundled fixture are

```text
573aed6272941797496a69cc136f210f17664d54d7e575d88618dc0c92cd0a22  timeline.csv
6777d95b93ae2cde49cc7eac161f2717b72226772b92b96ce71c76bb499c7c12  findings.json
```

Compare only these two canonical files across runs. Run IDs and timestamps vary. The run manifest, custody entries, summary, and database bytes can differ. Verification covers the frozen outputs listed in `run-manifest.json`. It does not authenticate the origin of the manifest, re-read the original inputs, or cover later evaluations and exports.

## Run each step separately

This workflow lets an investigator finish the reconstruction before receiving any labels. Each `run` needs a new directory. An `export` needs a new filename in an existing directory.

```powershell
$caseFile = '.\fixtures\demo\manifest.json'
$baseline = '.\runs\baseline-01'
$reduced = '.\runs\no-disk-01'
.\.venv\Scripts\python.exe -m revenant run --case $caseFile --out $baseline
.\.venv\Scripts\python.exe -m revenant verify --run $baseline
.\.venv\Scripts\python.exe -m revenant run --case $caseFile --omit disk --out $reduced
.\.venv\Scripts\python.exe -m revenant verify --run $reduced
```

Inspect `summary.md` and `findings.json`. Use an evidence ID and its one-based line locator to inspect the corresponding original record. The `EV-02` disk records on lines 2 and 3 describe the same completed write. Both remain visible in the timeline, and the reconstruction cites them in a single save finding.

```powershell
.\.venv\Scripts\python.exe -m revenant export --run $baseline --host FS01 --source disk --assessment corroborated --q Forecast.xlsx --start 2026-11-12T09:12:48Z --end 2026-11-12T09:12:49Z --out .\runs\writes-01.csv
Import-Csv -LiteralPath .\runs\writes-01.csv | Select-Object event_id, utc, host, kind, evidence_id, locator
```

The example returns two observations. Export includes every matching row across all pages. Start and end are inclusive. Use explicit UTC offsets for clarity. An assessment filter selects observations cited by a finding with that assessment.

When the labels are available, score the full run with or without the comparison.

```powershell
$truth = '.\validation\demo\actions.csv'
.\.venv\Scripts\python.exe -m revenant score --run $baseline --truth $truth
.\.venv\Scripts\python.exe -m revenant score --run $baseline --truth $truth --against $reduced
```

Each invocation writes a new JSON result into the baseline's `evaluations/` directory. Use one `--against` per reduced run. Comparisons require identical input manifests, versions, and rule settings, with exactly one distinct source family omitted per variant. A standalone score requires no comparison.

## Interpret the demo

The baseline contains 17 observations, five findings, and zero rejected records. One observation is undated. The five reference actions are a process start, a document open, a connection, a completed save, and a process close.

| Source omitted | Same UTC second | Unresolved findings | What changed |
|---|---:|---:|---|
| None | 5/5 | 0 | The request, network activity, and server write support the save. |
| Disk | 4/5 | 1 | The request and connection survive. Completion of the save remains unresolved. |
| Memory | 5/5 | 0 | Windows still records the process start, which loses independent corroboration. |
| Network | 4/5 | 0 | The connection disappears. The request and completed write still support the save. |
| Windows | 2/5 | 0 | The connection and server write remain. The process boundaries and document open disappear. |

The scorer first matches exact UTC calendar seconds, then accepts remaining one-to-one matches within two whole seconds for the broader matched count. Action, host, peer, and object must agree. Same-second recovery divides exact matches by all reference actions. Precision divides all matches by resolved predictions. Unresolved findings appear separately. Empty denominators produce `null`.

This small synthetic case checks pipeline behavior and demonstrates the effect of missing evidence. It cannot establish accuracy on independent VANTAGE sessions. The answer key has no technique labels, so ATT&CK coverage is unmeasured. The [input guide](inputs.md) describes the supported CSV and JSONL projections, timestamp precision, and limits of in-memory processing.
