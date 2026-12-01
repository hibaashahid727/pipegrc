"""Run a full scan: read a workflow file, run the rules, and score the frameworks.

In plain words, one scan does this:
1. Read the workflow file and turn it into a structured form.
2. Run each finished rule on it. Each rule returns a list of problems it found.
3. Attach the framework controls to each problem, so every problem shows its references.
4. Give the problems to the scorer, which calculates a percentage for each framework.
5. Count how many controls passed, failed, or could not be assessed.
"""

import sys
from pathlib import Path
from typing import Any

from app.detection.parser import parse_workflow
from app.detection.rules import check_r1, check_r2, check_r4, check_r5, check_r6, check_r7
from app.detection.tracer import trace_r3
from app.grc.scorer import FAIL, NOT_ASSESSABLE, PASS, compute_scores, load_mapping

IMPLEMENTED_RULES = {"R1": check_r1, "R2": check_r2, "R3": trace_r3, "R4": check_r4, "R5": check_r5, "R6": check_r6, "R7": check_r7}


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


def scan_file(path: str | Path) -> dict[str, Any]:
    """Scan one workflow file and return its findings and framework scores."""
    workflow = parse_workflow(path)
    mapping = load_mapping()

    findings: list[dict[str, Any]] = []
    for check in IMPLEMENTED_RULES.values():
        findings.extend(check(workflow))

    attach_references(findings, mapping)

    # The scorer needs to know which rules actually ran, so it never
    # counts an unchecked rule as a pass.
    scores = compute_scores(findings, set(IMPLEMENTED_RULES), mapping)
    return {"file": str(path), "findings": findings, "scores": scores}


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
        print(f"  [{finding['severity']}] {finding['rule']}: {finding['message']}")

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