from pathlib import Path

from app.detection.parser import parse_workflow
from app.detection.rules import check_r1, check_r2, check_r4, check_r5, check_r6, check_r7
from app.detection.tracer import trace_r3
from app.pipeline import attach_references, load_mapping

FIXTURES = Path(__file__).parent / "fixtures"

REQUIRED_FIELDS = {"rule", "severity", "location", "message", "fix"}

RULE_CHECKS = {
    "R1": check_r1,
    "R2": check_r2,
    "R3": trace_r3,
    "R4": check_r4,
    "R5": check_r5,
    "R6": check_r6,
    "R7": check_r7,
}


def test_every_finding_has_location_severity_controls_and_reason():
    # Evidence completeness KPI: every finding must carry these fields.
    mapping = load_mapping()
    checked = 0
    for fixture in FIXTURES.glob("*.yml"):
        workflow = parse_workflow(fixture)
        for rule_id, check in RULE_CHECKS.items():
            findings = attach_references(check(workflow), mapping)
            for finding in findings:
                checked += 1
                missing = REQUIRED_FIELDS - set(finding)
                assert not missing, f"{rule_id} in {fixture.name} is missing {missing}"
                assert finding["location"]
                assert finding["controls"]
                assert finding["fix"]
    assert checked > 0