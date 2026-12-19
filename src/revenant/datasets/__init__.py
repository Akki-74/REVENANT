"""Curated public data imports. Only the explicit --download operation uses the network."""

from collections import defaultdict
import hashlib
from importlib import import_module, metadata
from pathlib import Path
import tempfile
from urllib.request import urlopen

from ..pipeline import canonical, digest, fingerprint, now, reconstruct, verify, write
from ..store import query


DATASETS = ("windows", "disk", "network", "memory")
MAX_BYTES = 40 * 1024 * 1024  # Largest pinned Westminster Security export is 37.5 MB.


def acquire(reference: dict, cache: Path, download: bool) -> bytes:
    """Only trust exact registered bytes, including when the cache is populated."""
    expected = reference["sha256"]
    path = cache / expected
    if path.is_file():
        if path.stat().st_size > MAX_BYTES:
            raise ValueError(f"Source exceeds size limit: {path}")
        blob = path.read_bytes()
    else:
        if not download:
            raise ValueError(f"Source missing in {cache}: {reference['title']}. Use --download to populate it.")
        with urlopen(reference["url"], timeout=90) as response:
            if not response.geturl().startswith("https://"):
                raise ValueError("Expected an HTTPS dataset source")
            blob = response.read(MAX_BYTES + 1)
    if len(blob) > MAX_BYTES or hashlib.sha256(blob).hexdigest() != expected:
        raise ValueError(f"Source SHA-256 mismatch or oversized file: {reference['title']}")
    if not path.exists():
        cache.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as output:
            output.write(blob)
    return blob


def prepare(module, inputs: dict, directory: Path):
    """Build a small normalized evidence set. Raw files stay in the private cache."""
    rows = module.project(inputs)
    if not rows:
        raise ValueError(f"No observations selected for {module.SLUG}")
    groups = defaultdict(list)
    for row in rows:
        details = row["details"]
        if (details.get("input_key") not in inputs or not details.get("source_locator")
                or row["source"] != module.SLUG):
            raise ValueError("Invalid source or missing record locator")
        groups[row["source"], row["host"]].append({k: v for k, v in row.items() if k not in ("source", "host")})
    manifest = {"case_id": "PUBLIC-" + module.SLUG.upper(), "kind": "public", "title": module.TITLE,
                "provenance": list(module.SOURCES.values()), "limitations": module.LIMITATIONS,
                "evidence": []}
    directory.mkdir()
    for number, ((source, host), observations) in enumerate(sorted(groups.items()), 1):
        file = directory / f"{source}-{number}.jsonl"
        write(file, "".join(canonical(record) + "\n" for record in observations))
        manifest["evidence"].append({
            "evidence_id": f"{source.upper()}-{number:02}", "source": source, "host": host,
            "path": file.name, "format": "jsonl", "size_bytes": file.stat().st_size,
            "sha256": digest(file), "collected_at": now(), "collector": "REVENANT public data import",
        })
    path = directory / "manifest.json"
    write(path, canonical(manifest) + "\n")
    return path, len(rows)


def _import(slug, cache, download, folder):
    module = import_module(f".{slug}", __name__)
    inputs = {key: acquire(source, cache, download) for key, source in module.SOURCES.items()}
    manifest, count = prepare(module, inputs, folder / "evidence")
    run = folder / "run"
    meta = reconstruct(manifest, run)
    if count != meta["event_count"]:
        raise ValueError(f"Imported {meta['event_count']} of {count} selected records in {slug}")
    if slug == "windows":
        # The held-back channel never contributes to observations or inferred actions.
        frozen = verify(run)
        check = module.cross_check(inputs, query(run)["items"])
        check["manifest_sha256"] = frozen["manifest_sha256"]
        write(run / "channel-check.json", canonical({**check, "sha256": fingerprint(check)}) + "\n")
        verify(run)
        if frozen != meta:
            raise ValueError("Run changed before evaluation")
    return meta


def build_library(out: Path, cache: Path, names=DATASETS, download=False):
    if not names or not set(names).issubset(DATASETS) or len(set(names)) != len(names):
        raise ValueError("Expected distinct built-in dataset names")
    out = out.resolve()
    if out.exists() or cache.resolve().is_relative_to(out):
        raise ValueError("Use a fresh library directory separate from the cache")
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".import-", dir=out.parent) as stage:
        library = Path(stage) / "library"
        library.mkdir()
        summaries = {}
        for name in names:
            folder = library / name
            folder.mkdir()
            meta = _import(name, cache, download, folder)
            summaries[name] = {
                "events": meta["event_count"], "findings": meta["finding_count"],
                "timeline_sha256": meta["outputs"]["timeline.csv"],
                "findings_sha256": meta["outputs"]["findings.json"],
            }
        catalog = {"active": names[0], "cases": list(names), "summaries": summaries,
                   "parser_versions": {name: metadata.version(name) for name in ("evtx", "dissect.ntfs")}}
        write(library / "catalog.json", canonical(catalog) + "\n")
        library.rename(out)
    return catalog
