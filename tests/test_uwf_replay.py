from pathlib import Path

import pytest

from revenant.cli import main
from revenant.datasets.uwf import PINS
from revenant.pipeline import read


def test_uwf_cli_replay_when_cached(tmp_path):
    root = Path(__file__).resolve().parents[1]
    cache = root / "cases/source-cache"
    if not all((cache / checksum).is_file() for _, checksum in PINS.values()):
        pytest.skip("Optional UWF partitions are not cached")
    out = tmp_path / "control"
    assert main(["uwf", "--cache", str(cache), "--out", str(out)]) == 0
    report = read(out / "results.json")
    assert report == read(root / "validation/v1/uwf.json")
    stats = report["overall"]
    assert stats["positive_pairs"] == stats["positive_uids"] + 1
    assert stats["positive_pairs"] == stats["abstained_pairs"] == 592
