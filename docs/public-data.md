# REVENANT v0.2 public case library

The library contains **810 observations across four independent cases**. Each has its own host aliases, timeline, citations, findings and exports. The samples describe unrelated activity. They cannot support a single incident narrative or a VANTAGE accuracy score.

| Case and source | Selection | Observations | Findings |
|---|---|---:|---:|
| [Nextron Windows Server 2022 baseline](https://github.com/NextronSystems/evtx-baseline/releases/tag/v0.8.5) | Sysmon process starts and exits over five minutes | 511 | 511 |
| [Plaso NTFS sample](https://github.com/log2timeline/plaso/blob/34d63daad1beee52006f93de75ff17934700e3af/test_data/MFT) | Eight timestamp fields for each of 36 allocated system files | 288 | 0 |
| [Zeek worked example](https://docs.zeek.org/en/v8.1.2/log-formats.html#zeek-json-format-logs) | DNS and HTTP records from one capture | 6 | 2 |
| [Volatility PSList example](https://github.com/volatilityfoundation/volatility/wiki/Unified-Output#using-the-sqlite-renderer) | Five printed rows from a Windows process inventory | 5 | 0 |

## Open or reproduce the library

In the prepared workspace, run only the last command below. For a fresh checkout, [install dependencies and build the dashboard](cli.md#install-and-test) first. Use PowerShell at the repository root.

```powershell
.\.venv\Scripts\revenant.exe public --out runs/v02 --download
.\.venv\Scripts\revenant.exe serve --library runs/v02 --port 8768
```

Open [the case library](http://127.0.0.1:8768/). Use **Switch case** to choose a sample, **Open workspace** to search, and **Evidence** to see source URLs, hashes and limitations. The timeline CSV follows the current filters. The findings JSON covers the selected case. Stop the local server with Ctrl+C.

The importer uses the [source registry](../src/revenant/datasets/) and downloads only missing files when given `--download`. Each input must match its registered SHA-256, even on a cache hit. If an upstream document changes, the import stops. Keep the verified originals under `cases/source-cache/` for offline reproduction. The cache can contain more data than appears in the projections. Neither the cache nor the derived cases are tracked by Git.

Each import needs a fresh output path. To reproduce just two cases from the cache and verify their runs, use the following commands.

```powershell
.\.venv\Scripts\revenant.exe public --dataset windows --dataset disk --out runs/v02-recheck
.\.venv\Scripts\revenant.exe verify --run runs/v02-recheck/windows/run
.\.venv\Scripts\revenant.exe verify --run runs/v02-recheck/disk/run
```

The first selected case opens by default. A failed import discards the staged library. The cache remains available for another attempt.

## Read the Windows comparison

The [Windows importer](../src/revenant/datasets/windows.py) selects records logged on 4 April 2022 at or after 14:00 UTC and before 14:05 UTC. It uses Sysmon event IDs 1 and 5 to reconstruct 255 starts and 256 exits. A process can have started before this window or continued after it. The projection uses a host alias, process IDs and image basenames. It excludes command lines, user names and directory paths.

After freezing the findings, REVENANT checks Windows Security records 4688 and 4689 separately. Security records contribute no timeline entries or findings. Both logs must refer to the same machine. A pair requires the same action, process ID and case-insensitive image basename, with times at most two seconds apart. It must be the only candidate in both directions.

All 511 records paired uniquely. **498 fell within the same UTC second and 13 crossed a second boundary.** The two timestamps have different meanings. Sysmon gives action time and Security gives log time. The comparison reports the former minus the latter at microsecond precision. No independent action labels are available.

In [Evaluation](http://127.0.0.1:8768/?case=windows#workspace?view=Evaluation), expand the 13 pairs. For example, Sysmon record 491839 shows process 2980 exiting at `14:00:15.970000Z`. Security record 33159 shows `14:00:16.0010982Z`. The times differ by only 31.098 ms at comparison precision. Select the process to inspect the observation or download all pairs. The stored report is `windows/run/channel-check.json` and includes the run manifest hash.

## Interpret the other cases

- **Disk** uses [NTFS metadata](../src/revenant/datasets/disk.py) from segments 178–254. For the selected DLL and driver records, the first `$STANDARD_INFORMATION` and `$FILE_NAME` attributes each contribute creation, modification, metadata change and access times. Inspect the original 100 ns timestamps alongside normalized microsecond UTC values. A timestamp alone cannot establish execution or deliberate alteration.
- **Network** links six Zeek records to two single-source findings. Follow [the DNS and HTTP records](network-data.md) to see why an observed transfer cannot establish a local file save.
- **Memory** retains process creation times separately from observation time. The [published process list](memory-data.md) has no capture time, so the five observations stay undated.

## Check reproducibility

Each case contains `evidence/manifest.json`, normalized JSONL and a separate `run/` directory. The manifest time records local import. Each observation links to a normalized row and carries the original source key and record locator in its details. Use those locators to check the pinned source. The library catalog records parser versions, event and finding counts, and the SHA-256 values for `timeline.csv` and `findings.json`. Run IDs, receipt times and custody entries vary by import.

With all four sources cached, the [library tests](../tests/test_public_library.py) rebuild the complete set offline and compare the catalog with the [expected results](../validation/public/expected.json). Source-dependent tests skip when the corresponding cache files are absent.

```powershell
.\.venv\Scripts\python.exe -m pytest -q tests/test_public_library.py tests/test_windows_disk.py
```

These checks establish repeatability for the selected samples. The [synthetic experiment](cli.md#run-the-complete-synthetic-experiment) remains separate and supplies its own action labels.
