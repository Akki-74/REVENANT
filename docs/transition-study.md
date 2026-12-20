# Windows workstation and power events

This exploratory check uses two more [Westminster sessions](https://github.com/dx7er/msc-diss-7csef001w/tree/4786502481cb6de52d4b568c73b1281820390902/scenarios)
from the same Windows VM study. The [source registry](../src/revenant/datasets/lifecycle.json)
identifies the unwindowed event exports and separate logger CSVs. We read
the researcher's published notes, including timings, and inspected event counts
and timestamps before fixing this comparison. This rules out a blind holdout.

| Session | Diary tasks | Windows records | Limits |
|---|---|---|---|
| [S6](https://github.com/dx7er/msc-diss-7csef001w/blob/4786502481cb6de52d4b568c73b1281820390902/scenarios/scenario_6/README.md) | A03 lock and A05 unlock | Security, Microsoft-Windows-Security-Auditing, [4800](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4800) and [4801](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4801) | Exclude the wait and the four sign-in or sign-out tasks with retrospectively recorded bounds. |
| [S10](https://github.com/dx7er/msc-diss-7csef001w/blob/4786502481cb6de52d4b568c73b1281820390902/scenarios/scenario_10/README.md) | A01 shutdown request and A03 power on | System, [User32 1074 and Kernel-General 12](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-unexpected-reboots-system-event-logs) | The first record indicates a request to shut down or restart. The OS start is a proxy for power on. The study reports host and guest clock disagreement. |

Use the latest recorded UTC date in each entire event export. Keep every
in-scope event on that date, including setup and teardown. Select by channel,
provider and numeric event ID. Exclude account names, machine identifiers
and payloads. Freeze both reconstructions before parsing either action diary.
Use the inclusive guest intervals as recorded, with inward microsecond
rounding, no extra tolerance and no fitted clock adjustments.

Report matches, misses and extra predictions against the diary for each
session separately. A genuine background or setup transition outside a task
counts as extra. The diary cannot establish whether that event was spurious.
These are single-source diagnostics. They do not measure precise action
times, human intent, launch-rule accuracy or cross-host recovery.
