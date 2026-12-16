"""Public check: upload one GitHub workflow file and get its findings and scores.

Nothing is saved. The uploaded file is written to a temporary folder, scanned,
and deleted before the response is returned.
"""

import tempfile
from pathlib import Path
from typing import Any

from fastapi import APIRouter, File, HTTPException, UploadFile
from fastapi.responses import FileResponse

from app.detection.parser import WorkflowParseError
from app.pipeline import scan_file

MAX_BYTES = 256 * 1024

router = APIRouter()

CHECK_PAGE = Path(__file__).resolve().parents[1] / "dashboard" / "check.html"


@router.get("/check", include_in_schema=False)
def check_page() -> FileResponse:
    """Serve the upload page."""
    return FileResponse(CHECK_PAGE, media_type="text/html")


@router.post("/api/check")
async def check_uploaded_file(file: UploadFile = File(...)) -> dict[str, Any]:
    """Scan one uploaded workflow file and return its problems and framework scores."""
    content = await file.read(MAX_BYTES + 1)
    if len(content) > MAX_BYTES:
        raise HTTPException(status_code=413, detail="The file is larger than 256 KB.")
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "uploaded.yml"
        path.write_bytes(content)
        try:
            result = scan_file(path)
        except WorkflowParseError as exc:
            raise HTTPException(
                status_code=400,
                detail="This file could not be read as a GitHub workflow (YAML).",
            ) from exc
    return {
        "problems": len(result["findings"]),
        "findings": result["findings"],
        "scores": result["scores"],
    }