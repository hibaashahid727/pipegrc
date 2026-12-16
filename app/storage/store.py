"""SQLite evidence store: scans, score history, accepted risks, and an audit log.

In plain words:
- Every scan is saved, so two scans of the same repository can be compared.
- An accepted risk (a waiver) needs a written justification. Without one, it is refused.
- Every change is written to an audit log. The database blocks any edit or
  deletion of that log, so the record of who accepted what, and why, stays intact.
"""

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_DATABASE = Path(__file__).resolve().parents[2] / "evidence.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    repository TEXT NOT NULL,
    file TEXT NOT NULL,
    scanned_at TEXT NOT NULL,
    findings_json TEXT NOT NULL,
    scores_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS waivers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    repository TEXT NOT NULL,
    finding_key TEXT NOT NULL,
    justification TEXT NOT NULL,
    author TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    action TEXT NOT NULL,
    detail TEXT NOT NULL,
    author TEXT NOT NULL,
    at TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS audit_log_no_update
BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit log is append-only');
END;
CREATE TRIGGER IF NOT EXISTS audit_log_no_delete
BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit log is append-only');
END;
"""


class WaiverError(Exception):
    """Raised when an accepted risk is refused, for example without a justification."""


def connect(path: str | Path = DEFAULT_DATABASE) -> sqlite3.Connection:
    """Open the database, creating the tables the first time."""
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    return conn


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _audit(conn: sqlite3.Connection, action: str, detail: str, author: str) -> None:
    conn.execute(
        "INSERT INTO audit_log (action, detail, author, at) VALUES (?, ?, ?, ?)",
        (action, detail, author, _now()),
    )


def save_scan(
    conn: sqlite3.Connection,
    repository: str,
    file: str,
    findings: list[dict[str, Any]],
    scores: dict[str, Any],
) -> int:
    """Save one scan and return its ID."""
    cursor = conn.execute(
        "INSERT INTO scans (repository, file, scanned_at, findings_json, scores_json) "
        "VALUES (?, ?, ?, ?, ?)",
        (repository, file, _now(), json.dumps(findings), json.dumps(scores)),
    )
    _audit(conn, "scan", f"saved scan of {file} for {repository}", "system")
    conn.commit()
    return cursor.lastrowid


def add_waiver(
    conn: sqlite3.Connection,
    repository: str,
    finding_key: str,
    justification: str,
    author: str,
) -> int:
    """Accept one finding as a risk. A written justification and an author are required."""
    if not justification or not justification.strip():
        raise WaiverError("an accepted risk needs a written justification")
    if not author or not author.strip():
        raise WaiverError("an accepted risk needs an author")

    justification = justification.strip()
    author = author.strip()
    cursor = conn.execute(
        "INSERT INTO waivers (repository, finding_key, justification, author, created_at) "
        "VALUES (?, ?, ?, ?, ?)",
        (repository, finding_key, justification, author, _now()),
    )
    detail = json.dumps(
        {"repository": repository, "finding": finding_key, "justification": justification}
    )
    _audit(conn, "waiver", detail, author)
    conn.commit()
    return cursor.lastrowid


def load_waivers(conn: sqlite3.Connection, repository: str) -> set[str]:
    """Return the finding keys that are accepted as risks for this repository."""
    rows = conn.execute(
        "SELECT finding_key FROM waivers WHERE repository = ?", (repository,)
    ).fetchall()
    return {row["finding_key"] for row in rows}


def score_history(conn: sqlite3.Connection, repository: str) -> list[dict[str, Any]]:
    """Return every saved scan of a repository, oldest first, with its framework scores."""
    rows = conn.execute(
        "SELECT id, file, scanned_at, scores_json FROM scans WHERE repository = ? ORDER BY id",
        (repository,),
    ).fetchall()
    history = []
    for row in rows:
        scores = json.loads(row["scores_json"])
        history.append(
            {
                "id": row["id"],
                "file": row["file"],
                "scanned_at": row["scanned_at"],
                "scores": {framework: data["score"] for framework, data in scores.items()},
            }
        )
    return history