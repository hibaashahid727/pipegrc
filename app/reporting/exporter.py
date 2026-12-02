"""Export one scan as JSON, SARIF, or a PDF evidence report.

In plain words:
- JSON is the complete scan as plain data, for other programs.
- SARIF is the standard format that GitHub and other security tools read.
- PDF is a readable report for a supervisor or auditor.

All three come from the same scan and each carries a timestamp.
Accepted risks stay in every export, marked as suppressed or accepted,
so nothing is hidden.
"""

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.grc.scorer import FAIL, NOT_ASSESSABLE, PASS
from app.pipeline import count_statuses, scan_file

FRAMEWORKS = ["NIST", "ISO", "PISF", "COBIT"]

RULE_TITLES = {
    "R1": "Unpinned third-party actions",
    "R2": "Hardcoded secrets",
    "R3": "Script injection",
    "R4": "pull_request_target with pull request code",
    "R5": "Over-broad token permissions",
    "R6": "Self-hosted runner risk",
    "R7": "Download-and-execute commands",
}

# SARIF levels: how serious a finding looks to a reader of the security tool.
SARIF_LEVEL = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note"}

STYLES = getSampleStyleSheet()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _location(finding: dict[str, Any]) -> str:
    """Return where a finding is. Rule R1 records its job instead of a full location."""
    return finding.get("location") or f"jobs > {finding.get('job', 'unknown')}"


def to_json(result: dict[str, Any]) -> dict[str, Any]:
    """Return the full scan as plain data, with a timestamp."""
    return {
        "tool": "PipeGRC",
        "generated_at": _now(),
        "file": result["file"],
        "repository": result.get("repository"),
        "findings": result["findings"],
        "scores": result["scores"],
    }


def to_sarif(result: dict[str, Any]) -> dict[str, Any]:
    """Return the scan in SARIF 2.1.0, the format GitHub and other security tools read."""
    rules = [
        {"id": rule_id, "name": title, "shortDescription": {"text": title}}
        for rule_id, title in RULE_TITLES.items()
    ]
    uri = result["file"].replace("\\", "/")

    results = []
    for finding in result["findings"]:
        item: dict[str, Any] = {
            "ruleId": finding["rule"],
            "level": SARIF_LEVEL.get(finding["severity"], "warning"),
            "message": {"text": finding["message"]},
            "locations": [
                {
                    "physicalLocation": {"artifactLocation": {"uri": uri}},
                    "logicalLocations": [{"fullyQualifiedName": _location(finding)}],
                }
            ],
            "properties": {
                "severity": finding["severity"],
                "fix": finding["fix"],
                "controls": finding["controls"],
                "cobitProcesses": finding["cobit_processes"],
            },
        }
        if finding.get("waived"):
            item["suppressions"] = [
                {"kind": "external", "justification": "Accepted risk recorded in the evidence store."}
            ]
        results.append(item)

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "PipeGRC", "version": "1.0.0", "rules": rules}},
                "invocations": [{"executionSuccessful": True, "endTimeUtc": _now()}],
                "results": results,
            }
        ],
    }


def _table(rows: list[list[Any]]) -> Table:
    """Build a bordered table where every cell wraps its text."""
    body = STYLES["BodyText"]
    cells = [[Paragraph(escape(str(cell)), body) for cell in row] for row in rows]
    table = Table(cells, repeatRows=1, hAlign="LEFT")
    table.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    return table


def to_pdf(result: dict[str, Any], path: str | Path) -> Path:
    """Write a readable PDF evidence report and return its path."""
    path = Path(path)
    body = STYLES["BodyText"]
    story: list[Any] = []

    story.append(Paragraph("PipeGRC Evidence Report", STYLES["Title"]))
    story.append(Paragraph(escape(f"Generated: {_now()}"), body))
    story.append(Paragraph(escape(f"File scanned: {result['file']}"), body))
    story.append(Paragraph(escape(f"Repository: {result.get('repository') or 'not set'}"), body))
    story.append(Spacer(1, 12))

    story.append(Paragraph("Framework scores", STYLES["Heading2"]))
    score_rows = [["Framework", "Score", "Passed", "Failed", "Not assessable"]]
    for framework in FRAMEWORKS:
        data = result["scores"][framework]
        counts = count_statuses(data["controls"])
        score = "no assessable controls" if data["score"] is None else f"{data['score']}%"
        score_rows.append([framework, score, counts[PASS], counts[FAIL], counts[NOT_ASSESSABLE]])
    story.append(_table(score_rows))
    story.append(Spacer(1, 12))

    story.append(Paragraph("Problems found", STYLES["Heading2"]))
    if not result["findings"]:
        story.append(Paragraph("No problems found.", body))
    else:
        problem_rows = [["Rule", "Severity", "Where", "Problem", "Status"]]
        for finding in result["findings"]:
            status = "accepted risk" if finding.get("waived") else "open"
            problem_rows.append(
                [finding["rule"], finding["severity"], _location(finding), finding["message"], status]
            )
        story.append(_table(problem_rows))
    story.append(Spacer(1, 12))

    for framework in FRAMEWORKS:
        story.append(Paragraph(f"{framework} controls", STYLES["Heading2"]))
        control_rows = [["Control", "Status"]]
        for control_id, status in result["scores"][framework]["controls"].items():
            control_rows.append([control_id, status])
        story.append(_table(control_rows))
        story.append(Spacer(1, 12))

    doc = SimpleDocTemplate(str(path), pagesize=A4, title="PipeGRC Evidence Report")
    doc.build(story)
    return path


def export_all(file: str | Path, out_dir: str | Path = "reports", repository: str | None = None) -> dict[str, Path]:
    """Scan one file and write all three export formats into the output folder."""
    result = scan_file(file, repository)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    stem = Path(file).stem
    json_path = out / f"{stem}.json"
    sarif_path = out / f"{stem}.sarif"
    pdf_path = out / f"{stem}.pdf"

    json_path.write_text(json.dumps(to_json(result), indent=2), encoding="utf-8")
    sarif_path.write_text(json.dumps(to_sarif(result), indent=2), encoding="utf-8")
    to_pdf(result, pdf_path)
    return {"json": json_path, "sarif": sarif_path, "pdf": pdf_path}


if __name__ == "__main__":
    for kind, written in export_all(sys.argv[1]).items():
        print(f"{kind}: {written}")
        