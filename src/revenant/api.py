"""Read-only HTTP view of one local, verified run."""

from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Query, Response
from fastapi.staticfiles import StaticFiles

from .pipeline import read, verify
from .scoring import latest
from .store import csv_text, query

WEB = Path(__file__).resolve().parents[2] / "web" / "dist"


def filters(host: str = "", source: str = "", assessment: str = "",
            q: str = "", start: str = "", end: str = "") -> dict:
    return dict(host=host, source=source, assessment=assessment, q=q, start=start, end=end)


Selection = Annotated[dict, Depends(filters)]


def create_app(root: Path, web: Path = WEB) -> FastAPI:
    root = root.resolve()
    meta = verify(root)
    findings = read(root / "findings.json")
    app = FastAPI(title="REVENANT", docs_url=None, redoc_url=None)

    def select(**kwargs):
        try:
            return query(root, **kwargs)
        except (ValueError, OverflowError) as exc:
            raise HTTPException(422, str(exc)) from exc

    @app.get("/api/case")
    def overview():
        return {**meta, "findings": findings, "evaluation": latest(root, meta)}

    @app.get("/api/events")
    def events(selection: Selection, offset: int = Query(0, ge=0), limit: int = Query(25, ge=1, le=500)):
        return select(**selection, limit=limit, offset=offset)

    @app.get("/api/events/{event_id}")
    def event(event_id: str):
        rows = select(event_id=event_id)["items"]
        if not rows:
            raise HTTPException(404, "Observation not found")
        return rows[0]

    @app.get("/api/findings")
    def get_findings():
        return findings

    @app.get("/api/export.csv")
    def export(selection: Selection):
        return Response(csv_text(select(**selection)["items"]), media_type="text/csv",
                        headers={"Content-Disposition": 'attachment; filename="timeline.csv"'})

    if (web / "index.html").is_file():
        app.mount("/", StaticFiles(directory=web, html=True), name="dashboard")
    return app
