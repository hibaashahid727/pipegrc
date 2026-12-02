"""Run a full scan: read a workflow file, run the rules, and score the frameworks.

In plain words, one scan does this:
1. Read the workflow file and turn it into a structured form.
2. Run each finished rule on it. Each rule returns a list of problems it found.
3. Attach the framework controls to each problem, so every problem shows its references.
4. Mark any problem that someone has formally accepted as a risk (a waiver).
5. Score the frameworks, leaving accepted problems out of the score.
6. Count how many controls passed, failed, or could not be assessed.
"""

import sys
from pathlib import Path
from typing import Any, Iterable

from app.detection.parser import parse_workflow
from app.detection.rules import check_r1, check_r2, check_r4, check_r5, check_r6, check_r7
from app.detection.tracer import trace_r3
from app.grc.scorer import FAIL, NOT_ASSESSABLE, PASS, compute_scores, load_mapping
from app.storage.store import load_waivers, save_scan

IMPLEMENTED_RULES = {"R1": check_r1, "R2": check_r2, "R3": trace_r3, "R4": check_r4, "R5": check_r5, "R6": check_r6, "R7": check_r7}


def finding_key(finding: dict[str, Any]) -> str:
    """A stable name for one finding, used to match it against a waiver."""
    return f"{finding['rule']}: {finding['message']}"


def attach_references(findings: list[dict[str, Any]], mapping: dict[str, Any]) -> list[dict[str, Any]]:
    """Add each finding's framework controls and the names of its COBIT processes."""
    process_names = mapping.get("cobit_process_names", {})
    for finding in findings:
        controls = mapping["rules"][finding["rule"]]["controls"]
        finding["controls"] = {framework: list(ids) for framework, ids in controls.items()}
        finding["cobit_processes"] = [
            {"id": process_id, "name": process_names.get(process_id, "")}
            for process_id in controls.get("COBIT", [])
        ]
    return findings


def scan_file(
    path: str | Path,
    repository: str | None = None,
    waived: Iterable[str] = (),
) -> dict[str, Any]:
    """Scan one workflow file and return its findings and framework scores."""
    workflow = parse_workflow(path)
    mapping = load_mapping()
    waived_keys = set(waived)

    findings: list[dict[str, Any]] = []
    for check in IMPLEMENTED_RULES.values():
        findings.extend(check(workflow))

    attach_references(findings, mapping)
    for finding in findings:
        finding["waived"] = finding_key(finding) in waived_keys

    # An accepted problem stays in the report, but it does not lower the score.
    still_open = [finding for finding in findings if not finding["waived"]]

    # The scorer needs to know which rules actually ran, so it never
    # counts an unchecked rule as a pass.
    scores = compute_scores(still_open, set(IMPLEMENTED_RULES), mapping)
    return {"file": str(path), "repository": repository, "findings": findings, "scores": scores}


def scan_and_store(conn: Any, path: str | Path, repository: str) -> dict[str, Any]:
    """Scan a file, apply the repository's accepted risks, and save the result."""
    waived = load_waivers(conn, repository)
    result = scan_file(path, repository, waived)
    save_scan(conn, repository, str(path), result["findings"], result["scores"])
    return result


def count_statuses(controls: dict[str, str]) -> dict[str, int]:
    """Count how many controls passed, failed, or could not be assessed."""
    counts = {PASS: 0, FAIL: 0, NOT_ASSESSABLE: 0}
    for status in controls.values():
        counts[status] += 1
    return counts


def print_report(result: dict[str, Any]) -> None:
    """Print the scan in a form a compliance officer can read."""
    print(f"Scanned: {result['file']}")
    print(f"Problems found: {len(result['findings'])}")
    for finding in result["findings"]:
        tag = "  [accepted risk]" if finding["waived"] else ""
        print(f"  [{finding['severity']}] {finding['rule']}: {finding['message']}{tag}")

    print("Framework scores:")
    for framework, data in result["scores"].items():
        score = data["score"]
        shown = "no assessable controls" if score is None else f"{score}%"
        counts = count_statuses(data["controls"])
        print(
            f"  {framework}: {shown}  "
            f"(passed {counts[PASS]}, failed {counts[FAIL]}, "
            f"not assessable {counts[NOT_ASSESSABLE]})"
        )


if __name__ == "__main__":
    print_report(scan_file(sys.argv[1]))