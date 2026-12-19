"""Check the public evaluation plan and the precise v0.3 rule and scoring sources."""

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SHA256 = "3db2016e2446295e2c14e260d26f41018d9980f07035d2a481ae22ad39f33647"
PLAN = json.loads((ROOT / "protocol.json").read_bytes())


def _check(path, expected):
    normalized = path.read_bytes().replace(b"\r\n", b"\n")
    if hashlib.sha256(normalized).hexdigest() != expected:
        raise ValueError(f"Frozen evaluation source changed: {path.name}")
    return normalized


def verify():
    raw = _check(ROOT / "protocol.json", SHA256)
    if PLAN != json.loads(raw):
        raise ValueError("Evaluation plan drift")
    for module, digest in PLAN["sha256"].items():
        _check(ROOT / f"{module}.py", digest)


def check_sessions(config, cases, expected):
    names = list(expected)
    if (config.get("protocol_sha256") != SHA256 or config.get("cases") != names
            or config.get("active") != names[0] or set(config["summaries"]) != set(names)
            or list(cases) != names):
        raise ValueError("Invalid evaluation population or protocol")
    for meta in cases.values():
        if any(meta["config"]["clock_offsets_ms"].values()):
            raise ValueError("Clock offsets are excluded by the evaluation protocol")
