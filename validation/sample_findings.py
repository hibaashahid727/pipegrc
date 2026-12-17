"""Measure precision on real findings from GitHub scans.

Two steps:
  python validation\\sample_findings.py make    writes validation\\review_sample.csv
  python validation\\sample_findings.py score   reads the verdicts and prints precision per rule

Open review_sample.csv in Excel or VS Code. For each row, open the link, check the
lines named in the location, then write "real" (the finding is a true problem) or
"false" (the finding is a false alarm) in the verdict column.
"""

import csv
import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.storage.store import connect  # noqa: E402

SAMPLE_FILE = Path("validation") / "review_sample.csv"
SAMPLE_PER_RULE = 6
MIN_REVIEWED = 5
SEED = 2026
RULES = ["R1", "R2", "R3", "R4", "R5", "R6", "R7"]
FIELDS = ["id", "repository", "workflow_file", "rule", "location", "message", "github_link", "verdict"]


def github_link(repository: str, label: str) -> str:
    """Link to the workflow file on GitHub's main branch, so a reviewer can read its lines."""
    path = label.split(":", 1)[1]
    return f"https://github.com/{repository}/blob/main/{path}"


def distinct_github_findings(conn):
    """Return each distinct finding from scans of GitHub workflow files, once."""
    seen = {}
    rows = conn.execute("SELECT repository, file, findings_json FROM scans").fetchall()
    for row in rows:
        repository, label = row["repository"], row["file"]
        if not label.startswith(repository + ":.github/workflows/"):
            continue
        for finding in json.loads(row["findings_json"]):
            key = (repository, label, finding["rule"], finding.get("location", finding["message"]))
            seen.setdefault(key, (repository, label, finding))
    return list(seen.values())


def make() -> None:
    conn = connect()
    candidates = distinct_github_findings(conn)
    if not candidates:
        print("No findings from GitHub scans were found. Scan a repository on the dashboard first.")
        return
    rng = random.Random(SEED)
    chosen = []
    for rule in RULES:
        pool = sorted([c for c in candidates if c[2]["rule"] == rule], key=lambda c: (c[0], c[1], c[2].get("location", c[2]["message"])))
        chosen.extend(rng.sample(pool, min(SAMPLE_PER_RULE, len(pool))))
    SAMPLE_FILE.parent.mkdir(parents=True, exist_ok=True)
    with SAMPLE_FILE.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        for index, (repository, label, finding) in enumerate(chosen, start=1):
            writer.writerow({
                "id": index,
                "repository": repository,
                "workflow_file": label.split(":", 1)[1],
                "rule": finding["rule"],
                "location": finding.get("location", "(not recorded in older scans)"),
                "message": finding["message"],
                "github_link": github_link(repository, label),
                "verdict": "",
            })
    print(f"Wrote {len(chosen)} findings to {SAMPLE_FILE}. Fill in the verdict column, then run: python validation\\sample_findings.py score")


def score() -> None:
    if not SAMPLE_FILE.exists():
        print("No sample found. Run: python validation\\sample_findings.py make")
        return
    with SAMPLE_FILE.open(encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    counts = {rule: {"real": 0, "false": 0, "blank": 0} for rule in RULES}
    unclear = 0
    for row in rows:
        verdict = row["verdict"].strip().lower()
        if verdict in ("real", "false"):
            counts[row["rule"]][verdict] += 1
        else:
            counts[row["rule"]]["blank"] += 1
            if verdict:
                unclear += 1
    print(f"{'Rule':<6}{'Reviewed':>9}{'Real':>6}{'False':>7}{'Precision':>11}  Note")
    total_real = total_false = 0
    for rule in RULES:
        c = counts[rule]
        reviewed = c["real"] + c["false"]
        total_real += c["real"]
        total_false += c["false"]
        precision = f"{c['real'] / reviewed:.0%}" if reviewed else "n/a"
        note = "too few reviewed" if reviewed < MIN_REVIEWED else ""
        if c["blank"]:
            note = (note + f" {c['blank']} not reviewed").strip()
        print(f"{rule:<6}{reviewed:>9}{c['real']:>6}{c['false']:>7}{precision:>11}  {note}")
    total = total_real + total_false
    overall = f"{total_real / total:.0%}" if total else "n/a"
    print(f"{'All':<6}{total:>9}{total_real:>6}{total_false:>7}{overall:>11}")
    if unclear:
        print(f"Warning: {unclear} verdict(s) were neither 'real' nor 'false' and were not counted.")


if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    if command == "make":
        make()
    elif command == "score":
        score()
    else:
        print("Usage: python validation\\sample_findings.py make | score")
