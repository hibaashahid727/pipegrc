"""Validation run for the report: scan repositories, time each one, and break the results down.

In plain words:
- Read one GitHub address per line from validation\\repos.txt.
- Scan each repository and time how long it takes.
- Count the problems found for each rule (R1 to R7).
- Count the failed controls for each framework, and record each framework's average score.
- Write one row per repository to reports\\validation.csv.

This measures speed, coverage, and the breakdown of findings. It does NOT measure accuracy.
"""

import csv
import time
from pathlib import Path
from typing import Any

from app.grc.scorer import FAIL
from app.integration.github_client import RepoError, scan_repository
from app.storage.store import connect

REPOS_FILE = Path("validation") / "repos.txt"
OUTPUT_FILE = Path("reports") / "validation.csv"
TIME_TARGET_SECONDS = 10.0
RULES = ["R1", "R2", "R3", "R4", "R5", "R6", "R7"]
FRAMEWORKS = ["NIST", "ISO", "PISF", "COBIT"]
FIELDS = (
    ["repository", "seconds", "files", "problems", "unreadable_files", "error"]
    + [f"{rule}_findings" for rule in RULES]
    + [f"{fw}_failed_controls" for fw in FRAMEWORKS]
    + [f"{fw}_average_score" for fw in FRAMEWORKS]
)


def read_repos(path: Path = REPOS_FILE) -> list[str]:
    """Return the GitHub addresses in the file, skipping blank lines and comments."""
    lines = path.read_text(encoding="utf-8").splitlines()
    return [line.strip() for line in lines if line.strip() and not line.strip().startswith("#")]


def empty_row(url: str) -> dict[str, Any]:
    """Return a row with every count set to zero."""
    row: dict[str, Any] = {field: 0 for field in FIELDS}
    row["repository"] = url
    row["error"] = ""
    row["seconds"] = 0.0
    return row


def scan_one(url: str, conn: Any) -> dict[str, Any]:
    """Scan one repository and return its timing and breakdown as one row."""
    row = empty_row(url)
    start = time.perf_counter()
    try:
        results = scan_repository(url, conn)
        scanned = [item for item in results if "findings" in item]
        row["files"] = len(results)
        row["unreadable_files"] = len(results) - len(scanned)

        scores: dict[str, list[float]] = {fw: [] for fw in FRAMEWORKS}
        for item in scanned:
            row["problems"] += len(item["findings"])
            for finding in item["findings"]:
                row[f"{finding['rule']}_findings"] += 1
            for fw in FRAMEWORKS:
                data = item["scores"][fw]
                row[f"{fw}_failed_controls"] += sum(1 for status in data["controls"].values() if status == FAIL)
                if data["score"] is not None:
                    scores[fw].append(data["score"])

        for fw in FRAMEWORKS:
            if scores[fw]:
                row[f"{fw}_average_score"] = round(sum(scores[fw]) / len(scores[fw]), 1)
    except RepoError as exc:
        row["error"] = str(exc)
    row["seconds"] = round(time.perf_counter() - start, 2)
    return row


def main() -> None:
    urls = read_repos()
    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    conn = connect()

    rows = []
    for url in urls:
        row = scan_one(url, conn)
        rows.append(row)
        print(f"{row['seconds']:>7}s  {row['files']} files  {row['problems']} problems  {url}  {row['error']}")

    with OUTPUT_FILE.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    fast_and_clean = [r for r in rows if not r["error"] and r["seconds"] < TIME_TARGET_SECONDS]
    print(
        f"\n{len(fast_and_clean)} of {len(rows)} repositories finished without error "
        f"in under {TIME_TARGET_SECONDS:.0f} seconds."
    )
    print(f"Written to {OUTPUT_FILE}")


if __name__ == "__main__":
    main()