"""Read-only HTTP views of explicitly selected, verified local cases."""

import json
from itertools import islice
from pathlib import Path
from typing import Annotated
import duckdb

from fastapi import Depends, FastAPI, HTTPException, Query, Response
from fastapi.staticfiles import StaticFiles

from . import lab
from .datasets import DATASETS
from .datasets.westminster import HOLDOUT, PAIRED, SESSIONS
from .study import HOLDOUT_ID, PAIRED_ID, RETROSPECTIVE, RETROSPECTIVE_ID, ID as STUDY_ID, verified_report
from .pipeline import channel_check, read, verify
from .scoring import latest
from .store import csv_text, query

WEB = Path(__file__).resolve().parents[2] / "web" / "dist"


def filters(host: str = "", source: str = "", assessment: str = "",
            q: str = "", start: str = "", end: str = "") -> dict:
    return dict(host=host, source=source, assessment=assessment, q=q, start=start, end=end)


Selection = Annotated[dict, Depends(filters)]


def _load(root: Path):
    meta = verify(root)
    findings = read(root / "findings.json")
    comparison = channel_check(root, meta)
    with duckdb.connect(str(root / "case.duckdb"), read_only=True) as db:
        citation_sources = dict(db.execute(
            "SELECT DISTINCT event_id, source FROM events JOIN citations USING(event_id)"
        ).fetchall())
    return {**meta, "findings": findings, "citation_sources": citation_sources,
            "channel_check": comparison["summary"] if comparison else None}


def create_app(root: Path | None = None, web: Path = WEB, *, library: Path | None = None) -> FastAPI:
    benchmark, evaluations = None, {}
    is_study = False
    if (root is None) == (library is None):
        raise ValueError("Provide one run or library")
    if library is None:
        active = "local"
        paths = {active: root.resolve()}
    else:
        library = library.resolve()
        config = read(library / "catalog.json")
        active = config["active"]
        names = config["cases"]
        study_id = config.get("study")
        is_study = study_id in (STUDY_ID, HOLDOUT_ID, PAIRED_ID, RETROSPECTIVE_ID)
        allowed = {STUDY_ID: SESSIONS, HOLDOUT_ID: HOLDOUT, PAIRED_ID: PAIRED,
                   RETROSPECTIVE_ID: RETROSPECTIVE, lab.ID: lab.PROFILES, None: DATASETS}.get(study_id, ())
        if (not isinstance(names, list) or any(s not in allowed for s in names)
                or active not in names or len(set(names)) != len(names)):
            raise ValueError("Invalid public case catalog")
        paths = {slug: (library / slug / "run").resolve() for slug in names}
        if any(not path.is_relative_to(library) for path in paths.values()):
            raise ValueError("Run outside selected library")
    cases = {slug: _load(path) for slug, path in paths.items()}
    if library is not None:
        kind = "lab" if study_id == lab.ID else "public"
        for slug, data in cases.items():
            expected = config["summaries"][slug]
            if (data["case_id"] != kind.upper() + "-" + slug.upper() or data.get("kind") != kind
                    or data["event_count"] != expected["events"]
                    or data["finding_count"] != expected["findings"]
                    or data["outputs"]["timeline.csv"] != expected["timeline_sha256"]
                    or data["outputs"]["findings.json"] != expected["findings_sha256"]
                    or slug == "windows" and not data["channel_check"]):
                raise ValueError(f"Case does not match the library: {slug}")
        if is_study:
            benchmark, evaluations = verified_report(library, config, cases)
        elif study_id == lab.ID:
            benchmark, evaluations = lab.verified_report(library, config, cases)
    catalog = [{"slug": slug, "sources": sorted({e["source"] for e in m["evidence"]
                                                if e["status"] == "verified"}),
                "kind": m.get("kind", "local"),
                **{k: m[k] for k in ("case_id", "title", "event_count", "finding_count")}}
               for slug, m in cases.items()]
    app = FastAPI(title="REVENANT", docs_url=None, redoc_url=None)

    def selected(case: str = "") -> str:
        if case and case not in paths:
            raise HTTPException(404, "Case not in this library")
        return case or active

    def select(slug, **kwargs):
        try:
            return query(paths[slug], **kwargs)
        except (ValueError, OverflowError) as exc:
            raise HTTPException(422, str(exc)) from exc

    @app.get("/api/cases")
    def list_cases(slug: str = Depends(selected)):
        return {"active": slug, "cases": catalog}

    @app.get("/api/case")
    def overview(slug: str = Depends(selected)):
        if benchmark is not None:
            return {**cases[slug], "evaluation": evaluations[slug], "benchmark": benchmark}
        return {**cases[slug], "evaluation": latest(paths[slug], cases[slug])}

    @app.get("/api/benchmark")
    def benchmark_report(slug: str = Depends(selected)):
        if benchmark is None:
            raise HTTPException(404, "This library has no benchmark")
        return benchmark

    @app.get("/api/channel-check")
    def comparison(slug: str = Depends(selected)):
        result = channel_check(paths[slug], cases[slug])
        if result is None:
            raise HTTPException(404, "No channel comparison in this case")
        return result

    @app.get("/api/events")
    def events(selection: Selection, offset: int = Query(0, ge=0), limit: int = Query(25, ge=1, le=500),
               slug: str = Depends(selected)):
        return select(slug, **selection, limit=limit, offset=offset)

    @app.get("/api/events/{event_id}")
    def event(event_id: str, slug: str = Depends(selected)):
        rows = select(slug, event_id=event_id)["items"]
        if not rows:
            raise HTTPException(404, "Observation not found")
        return rows[0]

    @app.get("/api/findings")
    def get_findings(slug: str = Depends(selected)):
        return cases[slug]["findings"]

    @app.get("/api/rejections")
    def rejections(offset: int = Query(0, ge=0), limit: int = Query(25, ge=1, le=500),
                   slug: str = Depends(selected)):
        total = sum(e["rejected"] for e in cases[slug]["evidence"])
        if offset >= total:
            return {"total": total, "items": []}
        with (paths[slug] / "rejections.jsonl").open(encoding="utf-8") as rows:
            return {"total": total, "items": [json.loads(r) for r in islice(rows, offset, offset + limit)]}

    @app.get("/api/export.csv")
    def export(selection: Selection, slug: str = Depends(selected)):
        return Response(csv_text(select(slug, **selection)["items"]), media_type="text/csv",
                        headers={"Content-Disposition": 'attachment; filename="timeline.csv"'})

    if (web / "index.html").is_file():
        app.mount("/", StaticFiles(directory=web, html=True), name="dashboard")
    return app
