"""Project the Volatility Foundation's published Windows PSList example."""

from datetime import datetime
import re


SLUG = "memory"
TITLE = "Windows process inventory from Volatility 2.5"
SOURCES = {
    "pslist": {
        "url": "https://raw.githubusercontent.com/wiki/volatilityfoundation/volatility/Unified-Output.md",
        "sha256": "09696c269a31a39da7ad113fb7cc5d58547374eab5c933571a9ede2667b45405",
        "title": "Volatility Foundation · Unified Output",
        "description": "Five Windows processes from the published SQLite PSList example.",
    }
}
LIMITATIONS = [
    "The published excerpt contains five rows. Parents outside that excerpt may be absent.",
    "Capture time is unknown. Process creation times remain separate from snapshot time.",
    "VOL-PSLIST is a local alias for this example. No machine identity or answer key is supplied.",
]

_SELECT = "sqlite> select * from PSList limit 5;"


def project(inputs: dict[str, bytes]) -> list[dict]:
    """Read only the five printed rows. The registry verifies the source digest."""
    lines = inputs["pslist"].decode("utf-8").splitlines()
    if lines.count(_SELECT) != 1:
        raise ValueError("Expected one SQLite PSList excerpt")
    start = lines.index(_SELECT) + 1
    if lines[start + 5:start + 6] != ["sqlite> .quit"]:
        raise ValueError("Expected exactly five PSList rows")

    result = []
    for index, line in enumerate(lines[start:start + 5], 1):
        fields = line.split("|")
        locator = f"line:{start + index}"
        if (len(fields) != 12 or fields[0] != str(index) or fields[11]
                or not re.fullmatch(r"[a-zA-Z0-9_-]+(?:\.exe)?", fields[3])
                or not all(re.fullmatch(r"[0-9]+", field) for field in fields[4:8])):
            raise ValueError(f"Unexpected PSList record at {locator}")
        created = None
        if fields[10]:
            created = datetime.strptime(fields[10], "%Y-%m-%d %H:%M:%S UTC+0000")
            created = created.isoformat() + "Z"
        pid, ppid, threads, handles = map(int, fields[4:8])
        result.append({
            "host": "VOL-PSLIST", "source": SLUG, "kind": "process_snapshot",
            "object": fields[3], "timestamp": None, "time_meaning": "snapshot",
            "details": {
                "input_key": "pslist", "source_locator": locator,
                "pid": pid, "ppid": ppid, "threads": threads, "handles": handles,
                "created_utc": created,
            },
        })
    return result
