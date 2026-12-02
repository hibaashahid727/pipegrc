"""Validation run for the report: scan public repositories and time each one.

In plain words:
- Read one GitHub address per line from validation\\repos.txt.
- Scan each repository and time how long it takes.
- Write one row per repository to reports\\validation.csv.
- Print how many finished without error in under 10 seconds.

This measures speed and coverage. It does NOT measure accuracy. Accuracy needs
a person to check each finding by hand, as the report's KPI table says.
"""

import csv
import time
from pathlib import Path
from typing import Any

from app.integration.github_client import RepoError, scan_repository
from app.storage.store import connect

REPOS_FILE = Path("validation") / "repos.txt"
OUTPUT_FILE = Path("reports") / "validation.csv"
TIME_TARGET_SECONDS = 10.0
FIELDS = ["repository", "seconds", "files", "problems", "unreadable_files", "error"]


def read_repos(path: Path = REPOS_FILE) -> list[str]:
    """Return the GitHub addresses in the file, skipping blank lines and comments."""
    lines = path.read_text(encoding="utf-8").splitlines()
    return [line.strip() for line in lines if line.strip() and not line.strip().startswith("#")]


def scan_one(url: str, conn: Any) -> dict[str, Any]:
    """Scan one repository and return its timing and counts as one row."""
    row: dict[str, Any] = {
        "repository": url,
        "seconds": 0.0,
        "files": 0,
        "problems": 0,
        "unreadable_files": 0,
        "error": "",
    }
    start = time.perf_counter()
    try:
        results = scan_repository(url, conn)
        row["files"] = len(results)
        row["problems"] = sum(len(item.get("findings", [])) for item in results)
        row["unreadable_files"] = sum(1 for item in results if "error" in item)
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
    