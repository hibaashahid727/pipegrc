"""Compliance scorer: turns rule findings into a score for each framework.

How it works, in plain words:
1. Each rule has a weight from its severity: Critical 10, High 7, Medium 4, Low 1.
2. Each control (for example NIST "SSDF PW.4") is linked to one or more rules.
3. A control FAILS if any linked rule found a problem.
4. A control PASSES only if every linked rule was actually run and found nothing.
5. If a linked rule was never run, the control is NOT ASSESSABLE, never a pass.
6. A framework's score is the share of its assessable control weight that passed.
"""

import json
from pathlib import Path
from typing import Any

PASS = "PASS"
FAIL = "FAIL"
NOT_ASSESSABLE = "NOT ASSESSABLE"

MAPPING_FILE = Path(__file__).resolve().parents[2] / "mapping" / "frameworks.json"


def load_mapping(path: Path = MAPPING_FILE) -> dict[str, Any]:
    """Read the versioned mapping data from disk."""
    return json.loads(Path(path).read_text(encoding="utf-8"))


def compute_scores(
    findings: list[dict[str, Any]],
    checked_rules: set[str],
    mapping: dict[str, Any] | None = None,
) -> dict[str, dict[str, Any]]:
    """Return a score and a status for every control, grouped by framework."""
    if mapping is None:
        mapping = load_mapping()

    weights = mapping["weights"]
    rules = mapping["rules"]
    failed_rules = {finding["rule"] for finding in findings}

    # Build a lookup: framework -> control -> the rules that check it.
    controls_by_framework: dict[str, dict[str, list[str]]] = {}
    for rule_id, rule in rules.items():
        for framework, control_ids in rule["controls"].items():
            for control_id in control_ids:
                controls_by_framework.setdefault(framework, {}).setdefault(control_id, []).append(rule_id)

    results: dict[str, dict[str, Any]] = {}
    for framework, controls in controls_by_framework.items():
        statuses: dict[str, str] = {}
        total_weight = 0
        failed_weight = 0

        for control_id, rule_ids in controls.items():
            # A control's weight is the sum of the weights of the rules that check it.
            weight = sum(weights[rules[r]["severity"]] for r in rule_ids)

            if any(r in failed_rules for r in rule_ids):
                status = FAIL
            elif all(r in checked_rules for r in rule_ids):
                status = PASS
            else:
                status = NOT_ASSESSABLE
            statuses[control_id] = status

            if status != NOT_ASSESSABLE:
                total_weight += weight
                if status == FAIL:
                    failed_weight += weight

        # Controls with no static check at all, such as COBIT EDM01.
        for control_id in mapping.get("not_assessable", {}).get(framework, []):
            statuses[control_id] = NOT_ASSESSABLE

        score = round(100 * (1 - failed_weight / total_weight), 1) if total_weight else None
        results[framework] = {"score": score, "controls": statuses}

    return results