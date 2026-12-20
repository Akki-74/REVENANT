"""Offline tests for the bounded, unscored Plaso transfer assessment."""

import csv
from hashlib import sha256
from io import BytesIO, StringIO
from pathlib import Path
import zlib

import pytest

from revenant.datasets import transfer
from revenant.pipeline import read, verify
from revenant.review import review


STAMP = "2023-01-01T01:02:03.111222+00:00"


def prefetch(image="CMD.EXE"):
    return [STAMP, "Last Time Executed", "LOG", "WinPrefetch",
            f"Prefetch [{image}] was executed - run count 1 path hints: private", "prefetch", "private", ""]


def security(image="cmd.exe", parent="explorer.exe"):
    fields = ["private"] * 15
    fields[5], fields[8], fields[13] = "C:\\private\\" + image, "private cmd.exe", parent
    message = ("[4688 / 0x1250] Provider identifier: {private} Source Name: Microsoft-Windows-Security-Auditing "
               "Strings: [" + "  ".join(map(repr, fields)) + "] Computer Name: private Record Number: 123")
    return [STAMP, "Creation Time", "EVT", "WinEVTX", message, "winevtx", "private", ""]


def fixture(monkeypatch, rows):
    out = StringIO(newline="")
    csv.writer(out).writerows([transfer.HEADER, *rows])
    data = out.getvalue().encode()
    blob = zlib.compress(data, wbits=-15)
    monkeypatch.setattr(transfer, "LENGTH", len(blob))
    monkeypatch.setattr(transfer, "PIN", sha256(blob).hexdigest())
    monkeypatch.setattr(transfer, "CSV_BYTES", len(data))
    monkeypatch.setattr(transfer, "CSV_ROWS", len(rows))
    monkeypatch.setattr(transfer, "CSV_SHA256", sha256(data).hexdigest())
    return blob


def test_download_and_projection_are_bounded_and_unscored(tmp_path, monkeypatch):
    rows = [security(), prefetch(), security("other.exe"), prefetch("other.exe")]
    blob = fixture(monkeypatch, rows)
    bounds = f"{transfer.FIRST}-{transfer.FIRST + len(blob) - 1}"

    def open_range(request, timeout):
        assert request.full_url == transfer.URL and request.get_header("Range") == f"bytes={bounds}"
        result = BytesIO(blob)
        result.status, result.geturl = 206, lambda: transfer.URL
        result.headers = {"Content-Range": f"bytes {bounds}/{transfer.ARCHIVE}"}
        return result

    monkeypatch.setattr(transfer, "urlopen", open_range)
    out, cache = tmp_path / "out", tmp_path / "cache"
    with pytest.raises(ValueError, match="--download"):
        transfer.build(out, cache)
    result = transfer.build(out, cache, True)
    assert result == read(out / "transfer.json")
    assert result["selected"] == {"windows": 1, "disk": 1} and result["skipped"] == 2
    assert not result["evaluated"]
    assert result["findings"] == 1 and result["unresolved"] == 0
    assert (cache / transfer.PIN).read_bytes() == blob
    assert verify(out / "run")["config"]["launch_rules"] == "intent-1"
    assert review(out / "run", tmp_path / "review.md") == {"findings": 1, "citations": 2, "scored": False}
    for path in [tmp_path / "review.md", out / "run" / "timeline.csv", *(out / "evidence").glob("*")]:
        assert "private" not in path.read_text(encoding="utf-8")
    with pytest.raises(ValueError, match="fresh"):
        transfer.build(out, cache)
    assert result == transfer.build(tmp_path / "replay", cache)


def test_wrong_range_refused_before_read(tmp_path, monkeypatch):
    class Response(BytesIO):
        status, headers = 206, {"Content-Range": "bytes 0-1/2"}

        def geturl(self):
            return transfer.URL

        def read(self, size):
            pytest.fail("Unexpected read of full archive or incorrect range")

    monkeypatch.setattr(transfer, "urlopen", lambda *args, **kwargs: Response())
    with pytest.raises(ValueError, match="range"):
        transfer.build(tmp_path / "out", tmp_path / "cache", True)
    assert not list(tmp_path.iterdir())


def test_tampering_fails_before_inflate(tmp_path, monkeypatch):
    blob = fixture(monkeypatch, [prefetch()])
    (tmp_path / transfer.PIN).write_bytes(blob[:-1] + bytes([blob[-1] ^ 1]))
    monkeypatch.setattr(transfer, "_project", lambda _: pytest.fail("Unverified source"))
    with pytest.raises(ValueError, match="SHA-256"):
        transfer.build(tmp_path / "out", tmp_path)
    assert not (tmp_path / "out").exists()


def test_full_stream_integrity_and_accounting(monkeypatch):
    blob = fixture(monkeypatch, [prefetch()])
    for broken in (blob[:-1], blob + b"extra"):
        with pytest.raises(ValueError):
            transfer._project(broken)
    monkeypatch.setattr(transfer, "CSV_ROWS", 2)
    with pytest.raises(ValueError, match="Incomplete"):
        transfer._project(blob)
    monkeypatch.setattr(transfer, "CSV_BYTES", 10)
    with pytest.raises(ValueError, match="Excess"):
        transfer._project(blob)


def test_no_user_claim_from_prefetch_only(tmp_path, monkeypatch):
    blob = fixture(monkeypatch, [prefetch(), security("other.exe")])
    (tmp_path / transfer.PIN).write_bytes(blob)
    out = tmp_path / "out"
    result = transfer.build(out, tmp_path)
    assert result["unresolved"] == result["findings"] == 1
    assert result["selected"]["windows"] == 0
    assert "No in-scope Security 4688" in (out / "run" / "summary.md").read_text(encoding="utf-8")


def test_full_pinned_transfer_if_cached(tmp_path):
    cache = Path(__file__).resolve().parents[1] / "cases" / "source-cache"
    if not (cache / transfer.PIN).exists():
        pytest.skip("Optional scenario 1 timeline not cached")
    out = tmp_path / "transfer"
    result = transfer.build(out, cache)
    assert result["selected"] == {"windows": 0, "disk": 41}
    assert result["rows"] == 2233799 and result["skipped"] == 2233758
    assert result["unresolved"] == result["findings"] == 41
    assert review(out / "run", tmp_path / "report.md") == {"findings": 41, "citations": 41, "scored": False}
