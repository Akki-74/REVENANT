# Windows process inventory

The [Volatility Foundation’s SQLite renderer example](https://github.com/volatilityfoundation/volatility/wiki/Unified-Output#using-the-sqlite-renderer) shows five records from a Windows process list produced by Volatility 2.5. REVENANT reads only those five rows in the [archived Markdown document](https://raw.githubusercontent.com/wiki/volatilityfoundation/volatility/Unified-Output.md). The registry verifies the document against the SHA-256 digest in [memory.py](../src/revenant/datasets/memory.py). The import requires no memory image or Volatility installation.

## Reading the records

All five observations appear under **Undated**. The documentation gives no capture time. Four rows contain a process creation time in UTC, shown separately in `details.created_utc`. The System row has no recorded start time. The evidence manifest records the time of local import.

Use the source key `pslist` and the one-based `details.source_locator` to check the original lines 160–164. For example, line 161 identifies a process whose parent PID is 4. The process name, PID, parent PID, thread count, handle count, and creation time are retained. Memory addresses, session identifiers, and unrelated sections of the document are excluded.

The local host label `VOL-PSLIST` identifies this example only. Treat the rows as a partial inventory. They cannot establish a complete process tree, an exact acquisition time, or a connection to another case. No independent action labels are available for scoring.
