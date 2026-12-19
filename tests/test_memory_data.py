"""Exercise the PSList projection offline with generated records."""

import pytest

from revenant.datasets.memory import project


def excerpt():
    # Decoys on either side ensure that only the selected table is projected.
    rows = ["Outside|before", "sqlite> select * from PSList limit 5;"]
    for i in range(1, 6):
        start = "" if i == 1 else f"2018-11-10 09:11:0{i} UTC+0000"
        rows.append(f"{i}|0|123456789|example{i}.exe|{i}|{i - 1}|3|9|-1|0|{start}|")
    return "\r\n".join([*rows, "sqlite> .quit", "Outside|after"]).encode()


def test_creation_time_never_becomes_capture_time():
    rows = project({"pslist": excerpt()})
    assert len(rows) == 5
    assert all(row["timestamp"] is None and row["time_meaning"] == "snapshot" for row in rows)
    assert [row["details"]["source_locator"] for row in rows] == [f"line:{i}" for i in range(3, 8)]
    assert rows[0]["details"]["created_utc"] is None
    assert rows[1] == {
        "host": "VOL-PSLIST", "source": "memory", "kind": "process_snapshot",
        "object": "example2.exe", "timestamp": None, "time_meaning": "snapshot",
        "details": {
            "input_key": "pslist", "source_locator": "line:4",
            "pid": 2, "ppid": 1, "threads": 3, "handles": 9,
            "created_utc": "2018-11-10T09:11:02Z",
        },
    }
    assert "123456789" not in str(rows)
    assert "Outside" not in str(rows)


@pytest.mark.parametrize("bad", [
    excerpt() * 2,
    excerpt().replace(b"PSList", b"another"),
    excerpt().replace(b"sqlite> .quit", b""),
    excerpt().replace(b"|example3.exe|", b"|unexpected|extra|"),
    excerpt().replace(b"example2.exe", b"C:/path/example2.exe"),
    excerpt().replace(b"UTC+0000", b"UTC+0300"),
    excerpt().replace(b"|3|9|", b"|x|9|"),
])
def test_malformed_input_cannot_produce_partial_inventory(bad):
    with pytest.raises(ValueError):
        project({"pslist": bad})
