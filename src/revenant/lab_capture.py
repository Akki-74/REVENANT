"""Collect one private loopback workload and a separate client reference diary."""

from concurrent.futures import ThreadPoolExecutor
import csv
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
from random import Random
import re
import socket
from struct import Struct
from tempfile import TemporaryDirectory
from time import sleep
from uuid import uuid4


_LOOPBACK = "127.0.0.1"
_HEADER = Struct("!16sI")
_TIMEOUT = 10
_MAX_SIZE = 8 * 1024 * 1024


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _schedule(seed, gap_ms):
    rng = Random(seed)
    writes = [True] * 16 + [False] * 4
    rng.shuffle(writes)
    # Nineteen inter-connection pauses. Paired deviations preserve their mean.
    gaps = [gap_ms]
    for _ in range(9):
        jitter = rng.uniform(0, gap_ms / 2)
        gaps.extend([gap_ms - jitter, gap_ms + jitter])
    rng.shuffle(gaps)
    return list(zip(writes, [0, *gaps], strict=True))


def _payload(token, size):
    """Inert, reproducible bytes. No existing files or user content are read."""
    return (token * ((size + len(token) - 1) // len(token)))[:size]


def _receive(sock, size):
    data = bytearray(size)
    remaining = memoryview(data)
    while remaining:
        count = sock.recv_into(remaining)
        if not count:
            raise ValueError("Incomplete loopback transfer")
        remaining = remaining[count:]
    return data


def _accept(listener, expected_peer, folder, size, ack_ms):
    """Observe acceptance first. Learn the basename from the protocol header."""
    connection, address = listener.accept()
    accepted = _now()
    with connection:
        if address != expected_peer:
            raise ValueError("Unexpected loopback client")
        connection.settimeout(_TIMEOUT)
        header = _receive(connection, _HEADER.size)
        token, length = _HEADER.unpack(header)
        if length not in (0, size):
            raise ValueError("Unexpected transfer size")
        data = _receive(connection, length)
        if connection.recv(1) or data != _payload(token, length):
            raise ValueError("Unexpected transfer bytes")
        # The path is always a fixed-length hex identifier under our private root.
        name = token.hex() + ".bin"
        if length:
            with (folder / name).open("xb") as output:
                output.write(data)
                output.flush()
                os.fsync(output.fileno())
            if ack_ms:
                sleep(ack_ms / 1000)
        connection.sendall(header + sha256(data).digest())
    return {"kind": "connection", "timestamp": accepted, "time_meaning": "tcp_accept",
            "object": name, "details": {"peer": "SERVER", "source_locator": "accept/" + name}}


def _client(sock, endpoint, token, size):
    """Timestamp completed client calls without consulting either evidence stream."""
    name = token.hex() + ".bin"
    header = _HEADER.pack(token, size)
    data = _payload(token, size)
    expected = header + sha256(data).digest()
    sock.connect(endpoint)
    connected = _now()
    sock.sendall(header)
    if size:
        sock.sendall(data)
    sock.shutdown(socket.SHUT_WR)
    if _receive(sock, len(expected)) != expected:
        raise ValueError("Invalid loopback acknowledgement")
    confirmed = _now()
    if sock.recv(1):
        raise ValueError("Extra acknowledgement bytes")
    labels = [("connection", name, connected)]
    if size:
        labels.append(("file_save", name, confirmed))
    return labels


def _workload(folder, seed, size, gap_ms, ack_ms):
    network, labels = [], []
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener, ThreadPoolExecutor(1) as worker:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        listener.settimeout(_TIMEOUT)
        listener.bind((_LOOPBACK, 0))
        listener.listen(1)
        for write_file, pause in _schedule(seed, gap_ms):
            if pause:
                sleep(pause / 1000)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
                client.settimeout(_TIMEOUT + ack_ms / 1000)
                client.bind((_LOOPBACK, 0))
                # Only accept the exact local endpoint reserved by this client.
                accepted = worker.submit(_accept, listener, client.getsockname(), folder, size, ack_ms)
                labels.extend(_client(client, listener.getsockname(), uuid4().bytes, size if write_file else 0))
            network.append(accepted.result())
    return network, labels


def _inspect(folder, size):
    """Inspect closed files without client labels, server logs, or the schedule."""
    disk = []
    for path in sorted(folder.iterdir()):
        if not re.fullmatch(r"[a-f0-9]{32}\.bin", path.name) or path.is_symlink() or not path.is_file():
            raise ValueError("Unexpected item in private capture directory")
        info = path.stat()
        if info.st_size != size:
            raise ValueError("Incomplete disk receipt")
        with path.open("rb") as file:
            data = file.read(size + 1)
        if data != _payload(bytes.fromhex(path.stem), size):
            raise ValueError("Disk receipt content mismatch")
        seconds, ns = divmod(info.st_mtime_ns, 1_000_000_000)
        stamp = datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
        disk.append({
            "kind": "file_write", "object": path.name, "timestamp": f"{stamp}.{ns // 1000:06d}Z",
            "time_meaning": "filesystem_last_write",
            "details": {"peer": "CLIENT", "source_locator": "closed/" + path.name,
                        "size_bytes": info.st_size, "sha256": sha256(data).hexdigest(),
                        "mtime_ns": str(info.st_mtime_ns)},
        })
    return disk


def _export(root, slug, network, disk, labels):
    evidence = root / "evidence"
    evidence.mkdir(parents=True)
    items = []
    for source, host, rows in (("network", "CLIENT", network), ("disk", "SERVER", disk)):
        path = evidence / f"{source}.jsonl"
        raw = "".join(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n" for row in rows).encode()
        path.write_bytes(raw)
        items.append({
            "evidence_id": source.upper() + "-01", "source": source, "host": host,
            "path": path.name, "format": "jsonl", "size_bytes": len(raw),
            "sha256": sha256(raw).hexdigest(), "collected_at": _now(), "clock_offset_ms": 0,
            "collector": "Loopback TCP accept log" if source == "network" else "Closed-file inspection",
        })
    manifest = {
        "case_id": "LAB-" + slug.upper(), "kind": "lab", "title": f"Loopback file transfers · {slug}",
        "evidence": items,
        "limitations": [
            "CLIENT and SERVER are roles on one machine with a shared clock. This is a controlled workload.",
            "The server timestamps TCP acceptance. A protocol header associates each socket with an opaque name.",
            "An inspected file's last-write time approximates completion. It cannot establish durability.",
            "The client labels successful connects and verified write acknowledgements. These can follow server events.",
            "Unique names and sequential requests simplify attribution. Four contacts carry no file data.",
        ],
    }
    (evidence / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")
    with (root / "actions.csv").open("x", encoding="utf-8", newline="") as file:
        writer = csv.writer(file, lineterminator="\n")
        writer.writerow(("action_id", "action", "host", "peer", "object", "utc"))
        for index, (action, name, when) in enumerate(labels, 1):
            writer.writerow((f"A{index:03}", action, "CLIENT", "SERVER", name, when))


def collect(directory: Path, slug: str, seed: int, *, size: int, gap_ms: int, ack_ms: int):
    """Publish one complete session after all payloads have been removed."""
    if (not isinstance(slug, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", slug)
            or any(type(value) is not int for value in (seed, size, gap_ms, ack_ms))
            or not 1 <= size <= _MAX_SIZE or not 0 <= gap_ms <= 10_000 or not 0 <= ack_ms <= 10_000):
        raise ValueError("Invalid lab session parameters")
    if directory.exists() or directory.is_symlink():
        raise ValueError("Expected a fresh session directory")
    directory.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".capture-", dir=directory.parent) as stage:
        output = Path(stage) / "session"
        with TemporaryDirectory(dir=stage) as temp:
            network, labels = _workload(Path(temp), seed, size, gap_ms, ack_ms)
            disk = _inspect(Path(temp), size)
        contacts = {row["object"] for row in network}
        if (len(network) != 20 or len(contacts) != 20 or len(labels) != 36 or len(disk) != 16
                or not all(row["object"] in contacts for row in disk)):
            raise ValueError("Incomplete lab session")
        _export(output, slug, network, disk, labels)
        output.rename(directory)
