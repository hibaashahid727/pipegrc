"""Validation run for the report: scan each repository several times, time every run, and break the results down.

In plain words:
- Read one GitHub address per line from validation\\repos.txt.
- Scan each repository RUNS times and record every run's time.
- Use the median of those runs as the repository's time.
- Count the problems for each rule (R1 to R7), and the failed controls for each framework.
- Call a repository 'typical' if its workflow-file count is at or below the median of all repositories.
- Write one row per repository to reports\\validation.csv and print a summary.

This measures speed, coverage, and the breakdown of findings. It does NOT measure accuracy.
"""

import csv
import statistics
import time
from pathlib import Path
from typing import Any

from app.grc.scorer import FAIL
from app.integration.github_client import RepoError, scan_repository
from app.storage.store import connect

REPOS_FILE = Path("validation") / "repos.txt"
OUTPUT_FILE = Path("reports") / "validation.csv"
TIME_TARGET_SECONDS = 10.0
RUNS = 5
RULES = ["R1", "R2", "R3", "R4", "R5", "R6", "R7"]
FRAMEWORKS = ["NIST", "ISO", "PISF", "COBIT"]
RUN_FIELDS = [f"run{i}_seconds" for i in range(1, RUNS + 1)]
FIELDS = (
    ["repository", "files", "problems", "unreadable_files", "error"]
    + RUN_FIELDS
    + ["median_seconds", "typical"]
    + [f"{rule}_findings" for rule in RULES]
    + [f"{fw}_failed_controls" for fw in FRAMEWORKS]
    + [f"{fw}_average_score" for fw in FRAMEWORKS]
)


def read_repos(path: Path = REPOS_FILE) -> list[str]:
    """Return the GitHub addresses in the file, skipping blank lines and comments."""
    lines = path.read_text(encoding="utf-8").splitlines()
    return [line.strip() for line in lines if line.strip() and not line.strip().startswith("#")]


def empty_row(url: str) -> dict[str, Any]:
    """Return a row with every count and time set to zero."""
    row: dict[str, Any] = {field: 0 for field in FIELDS}
    row["repository"] = url
    row["error"] = ""
    row["typical"] = ""
    for field in RUN_FIELDS + ["median_seconds"]:
        row[field] = 0.0
    return row


def record_breakdown(row: dict[str, Any], results: list[dict[str, Any]]) -> None:
    """Add the file, problem, rule, and framework counts from one scan to the row."""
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


def scan_one(url: str, conn: Any, runs: int = RUNS) -> dict[str, Any]:
    """Scan one repository several times and return its timing and breakdown as one row."""
    row = empty_row(url)
    results: list[dict[str, Any]] = []
    try:
        for index in range(1, runs + 1):
            start = time.perf_counter()
            results = scan_repository(url, conn)
            row[f"run{index}_seconds"] = round(time.perf_counter() - start, 2)
    except RepoError as exc:
        row["error"] = str(exc)
        return row

    times = [row[f"run{index}_seconds"] for index in range(1, runs + 1)]
    row["median_seconds"] = round(statistics.median(times), 2)
    record_breakdown(row, results)
    return row


def mark_typical(rows: list[dict[str, Any]]) -> float:
    """Mark each repository that has at most the median number of files as typical. Return the cutoff."""
    scanned = [row for row in rows if not row["error"]]
    if not scanned:
        return 0.0
    cutoff = statistics.median([row["files"] for row in scanned])
    for row in scanned:
        row["typical"] = "yes" if row["files"] <= cutoff else "no"
    return cutoff


def summarise(rows: list[dict[str, Any]], cutoff: float) -> None:
    """Print the results the report needs: typical repositories first, then all of them."""
    scanned = [row for row in rows if not row["error"]]
    typical = [row for row in scanned if row["typical"] == "yes"]
    typical_fast = [row for row in typical if row["median_seconds"] < TIME_TARGET_SECONDS]
    all_fast = [row for row in scanned if row["median_seconds"] < TIME_TARGET_SECONDS]

    print(f"\n{len(scanned)} of {len(rows)} repositories scanned without error, {RUNS} runs each.")
    print(
        f"Typical repositories (at most {cutoff:g} workflow files): "
        f"{len(typical_fast)} of {len(typical)} have a median under {TIME_TARGET_SECONDS:.0f} seconds."
    )
    print(f"All repositories: {len(all_fast)} of {len(scanned)} have a median under {TIME_TARGET_SECONDS:.0f} seconds.")


def main() -> None:
    urls = read_repos()
    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    conn = connect()

    rows = []
    for url in urls:
        row = scan_one(url, conn)
        rows.append(row)
        print(f"{row['median_seconds']:>7}s median  {row['files']} files  {row['problems']} problems  {url}  {row['error']}")

    cutoff = mark_typical(rows)
    with OUTPUT_FILE.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    summarise(rows, cutoff)
    print(f"Written to {OUTPUT_FILE}")


if __name__ == "__main__":
    main()