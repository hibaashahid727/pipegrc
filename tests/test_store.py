import sqlite3
from pathlib import Path

import pytest

from app.pipeline import finding_key, scan_and_store, scan_file
from app.storage.store import WaiverError, add_waiver, connect, load_waivers, save_scan, score_history

FIXTURES = Path(__file__).parent / "fixtures"

FIXED_WORKFLOW = """\
name: r1-pinned-action
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567
"""


def test_tc12_waived_finding_leaves_score_and_is_logged(tmp_path):
    conn = connect(tmp_path / "evidence.db")
    first = scan_file(FIXTURES / "r1_unpinned.yml", repository="demo")
    key = finding_key(first["findings"][0])

    add_waiver(conn, "demo", key, "Vendor reviewed this tag; pinning is planned.", "alice")
    result = scan_file(
        FIXTURES / "r1_unpinned.yml",
        repository="demo",
        waived=load_waivers(conn, "demo"),
    )

    # The finding is still shown, but it no longer lowers the score.
    assert result["findings"][0]["waived"] is True
    assert result["scores"]["NIST"]["score"] == 100.0

    # The audit log records the reason, the author, and the time.
    log = conn.execute("SELECT action, author, detail, at FROM audit_log ORDER BY id").fetchall()
    assert log[-1]["action"] == "waiver"
    assert log[-1]["author"] == "alice"
    assert "Vendor reviewed" in log[-1]["detail"]
    assert log[-1]["at"]


def test_tc13_empty_justification_is_rejected(tmp_path):
    conn = connect(tmp_path / "evidence.db")
    with pytest.raises(WaiverError):
        add_waiver(conn, "demo", "R1: some finding", "   ", "alice")
    assert load_waivers(conn, "demo") == set()


def test_audit_log_cannot_be_edited(tmp_path):
    conn = connect(tmp_path / "evidence.db")
    add_waiver(conn, "demo", "R1: some finding", "reason", "alice")
    with pytest.raises(sqlite3.DatabaseError):
        conn.execute("UPDATE audit_log SET author = 'mallory'")


def test_audit_log_cannot_be_deleted(tmp_path):
    conn = connect(tmp_path / "evidence.db")
    add_waiver(conn, "demo", "R1: some finding", "reason", "alice")
    with pytest.raises(sqlite3.DatabaseError):
        conn.execute("DELETE FROM audit_log")


def test_scan_is_saved_with_its_scores(tmp_path):
    conn = connect(tmp_path / "evidence.db")
    scan_and_store(conn, FIXTURES / "r1_unpinned.yml", "demo")
    rows = conn.execute("SELECT repository, scores_json FROM scans").fetchall()
    assert len(rows) == 1
    assert rows[0]["repository"] == "demo"
    assert "NIST" in rows[0]["scores_json"]


def test_tc16_two_scans_show_score_change(tmp_path):
    conn = connect(tmp_path / "evidence.db")
    fixed = tmp_path / "fixed.yml"
    fixed.write_text(FIXED_WORKFLOW, encoding="utf-8")

    scan_and_store(conn, FIXTURES / "r1_unpinned.yml", "demo")
    scan_and_store(conn, fixed, "demo")

    history = score_history(conn, "demo")
    assert len(history) == 2
    assert history[0]["scores"]["NIST"] == 73.1
    assert history[1]["scores"]["NIST"] == 100.0

    

def test_history_keeps_the_workflow_file_of_each_scan(tmp_path):
    conn = connect(tmp_path / "evidence.db")
    save_scan(conn, "demo", "demo:.github/workflows/a.yml", [], {"NIST": {"score": 100.0, "controls": {}}})
    save_scan(conn, "demo", "demo:.github/workflows/b.yml", [], {"NIST": {"score": 50.0, "controls": {}}})
    history = score_history(conn, "demo")
    assert [item["file"] for item in history] == [
        "demo:.github/workflows/a.yml",
        "demo:.github/workflows/b.yml",
    ]