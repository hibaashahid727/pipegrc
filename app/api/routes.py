"""REST API for PipeGRC: scan a repository, read results, accept risks, export reports.

The endpoints are:
- POST /api/scan: scan a GitHub repository's workflow files and save the results.
- GET /api/scans/{id}: read one saved scan, with its problems and scores.
- GET /api/history?repository=owner/repo: list the scores of every saved scan, oldest first.
- POST /api/waivers: accept a problem as a risk. A written justification is required.
- GET /api/export/{id}?format=json|sarif|pdf: download the evidence report for one scan.

The API reads from GitHub only. It writes only to the local evidence database.
"""

import json
import os
import sqlite3
import tempfile
from pathlib import Path
from typing import Any, Iterator

from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel
from starlette.background import BackgroundTask

from app.integration import github_client
from app.reporting.exporter import to_json, to_pdf, to_sarif
from app.storage.store import DEFAULT_DATABASE, WaiverError, add_waiver, connect, score_history

# The database file can be moved with the PIPEGRC_DB environment variable.
DATABASE_PATH = Path(os.environ.get("PIPEGRC_DB", DEFAULT_DATABASE))
EXPORT_FORMATS = {"json", "sarif", "pdf"}

app = FastAPI(title="PipeGRC", version="1.0.0")


class ScanRequest(BaseModel):
    url: str


class WaiverRequest(BaseModel):
    repository: str
    finding_key: str
    justification: str
    author: str


def get_db() -> Iterator[sqlite3.Connection]:
    """Open the evidence database for one request, and close it when the request ends."""
    conn = connect(DATABASE_PATH)
    try:
        yield conn
    finally:
        conn.close()


def _load_scan(conn: sqlite3.Connection, scan_id: int) -> sqlite3.Row:
    """Return one saved scan, or raise a 404 if it does not exist."""
    row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail=f"no scan with id {scan_id}")
    return row


@app.post("/api/scan")
def start_scan(body: ScanRequest, conn: sqlite3.Connection = Depends(get_db)) -> list[dict[str, Any]]:
    """Scan a repository's workflow files and return one summary per file."""
    try:
        results = github_client.scan_repository(body.url, conn)
    except github_client.RepoError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return [
        {
            "id": item.get("id"),
            "file": item["file"],
            "problems": len(item.get("findings", [])),
            "error": item.get("error"),
        }
        for item in results
    ]


@app.get("/api/scans/{scan_id}")
def read_scan(scan_id: int, conn: sqlite3.Connection = Depends(get_db)) -> dict[str, Any]:
    """Return one saved scan with its problems and framework scores."""
    row = _load_scan(conn, scan_id)
    return {
        "id": row["id"],
        "repository": row["repository"],
        "file": row["file"],
        "scanned_at": row["scanned_at"],
        "findings": json.loads(row["findings_json"]),
        "scores": json.loads(row["scores_json"]),
    }


@app.get("/api/history")
def read_history(
    repository: str = Query(..., min_length=3),
    conn: sqlite3.Connection = Depends(get_db),
) -> list[dict[str, Any]]:
    """Return the framework scores of every saved scan of a repository, oldest first."""
    return score_history(conn, repository)


@app.post("/api/waivers", status_code=201)
def accept_risk(body: WaiverRequest, conn: sqlite3.Connection = Depends(get_db)) -> dict[str, Any]:
    """Accept one problem as a risk. Refused without a written justification and an author."""
    try:
        waiver_id = add_waiver(conn, body.repository, body.finding_key, body.justification, body.author)
    except WaiverError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"id": waiver_id, "message": "accepted risk recorded in the audit log"}


@app.get("/api/export/{scan_id}")
def export_scan(
    scan_id: int,
    export_format: str = Query("json", alias="format"),
    conn: sqlite3.Connection = Depends(get_db),
):
    """Download the evidence report for one saved scan as JSON, SARIF, or PDF."""
    if export_format not in EXPORT_FORMATS:
        raise HTTPException(status_code=400, detail="format must be json, sarif, or pdf")

    row = _load_scan(conn, scan_id)
    result = {
        "file": row["file"],
        "repository": row["repository"],
        "findings": json.loads(row["findings_json"]),
        "scores": json.loads(row["scores_json"]),
    }

    if export_format == "json":
        return Response(json.dumps(to_json(result), indent=2), media_type="application/json")
    if export_format == "sarif":
        return Response(json.dumps(to_sarif(result), indent=2), media_type="application/json")

    # PDF is written to a temporary file, which is deleted once it has been sent.
    handle, name = tempfile.mkstemp(suffix=".pdf")
    os.close(handle)
    to_pdf(result, name)
    return FileResponse(
        name,
        media_type="application/pdf",
        filename=f"pipegrc-scan-{scan_id}.pdf",
        background=BackgroundTask(os.remove, name),
    )


# The dashboard is a single web page, served at the root address.
DASHBOARD_PAGE = Path(__file__).resolve().parents[1] / "dashboard" / "index.html"


@app.get("/", include_in_schema=False)
def dashboard() -> FileResponse:
    """Serve the dashboard web page."""
    return FileResponse(DASHBOARD_PAGE, media_type="text/html")


from app.api.check import router as check_router  # noqa: E402

app.include_router(check_router)