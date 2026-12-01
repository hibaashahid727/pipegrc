import json
from pathlib import Path

from app.detection.rules import check_r2, check_r4
from app.grc.scorer import compute_scores, load_mapping
from app.pipeline import attach_references, scan_file

FIXTURES = Path(__file__).parent / "fixtures"

# This token is fake on purpose. It has the right shape but cannot work.
FAKE_TOKEN = "ghp_" + "F" * 36

ALL_RULES = {"R1", "R2", "R3", "R4", "R5", "R6", "R7"}

DANGEROUS_WORKFLOW = {
    "on": "pull_request_target",
    "jobs": {
        "build": {
            "steps": [
                {
                    "uses": "actions/checkout@v4",
                    "with": {"ref": "${{ github.event.pull_request.head.sha }}"},
                }
            ]
        }
    },
}


def test_tc03_unpinned_action_is_high_and_fix_names_full_commit_id():
    finding = scan_file(FIXTURES / "r1_unpinned.yml")["findings"][0]
    assert finding["rule"] == "R1"
    assert finding["severity"] == "High"
    assert "full 40-character commit ID" in finding["fix"]


def test_tc05_secret_value_never_appears_in_finding():
    workflow = {"jobs": {"build": {"steps": [{"env": {"SOMETHING": FAKE_TOKEN}}]}}}
    findings = check_r2(workflow)
    assert len(findings) == 1
    assert findings[0]["severity"] == "Critical"
    assert FAKE_TOKEN not in json.dumps(findings[0])


def test_tc07_dangerous_trigger_finding_lists_all_four_frameworks():
    findings = attach_references(check_r4(DANGEROUS_WORKFLOW), load_mapping())
    assert len(findings) == 1
    assert findings[0]["severity"] == "Critical"
    assert set(findings[0]["controls"]) == {"NIST", "ISO", "PISF", "COBIT"}


def test_tc09_every_finding_carries_all_four_frameworks():
    result = scan_file(FIXTURES / "r1_unpinned.yml")
    assert result["findings"]
    for finding in result["findings"]:
        assert set(finding["controls"]) == {"NIST", "ISO", "PISF", "COBIT"}


def test_tc10_r1_shows_apo10_and_bai06_with_names():
    finding = scan_file(FIXTURES / "r1_unpinned.yml")["findings"][0]
    processes = {p["id"]: p["name"] for p in finding["cobit_processes"]}
    assert processes == {"APO10": "Manage Suppliers", "BAI06": "Manage Changes"}


def test_tc10_r4_shows_bai06_and_dss05_with_names():
    finding = attach_references(check_r4(DANGEROUS_WORKFLOW), load_mapping())[0]
    processes = {p["id"]: p["name"] for p in finding["cobit_processes"]}
    assert processes == {"BAI06": "Manage Changes", "DSS05": "Manage Security Services"}


def test_tc11_scores_match_hand_calculation():
    # Hand calculation, with only R1 failing and all seven rules run:
    # NIST: 28 of 104 weight failed -> 100 x (1 - 28/104) = 73.1
    # ISO: 21 of 104 weight failed -> 100 x (1 - 21/104) = 79.8
    # PISF: 14 of 66 weight failed -> 100 x (1 - 14/66) = 78.8
    # COBIT: 31 of 104 weight failed (EDM01 excluded) -> 100 x (1 - 31/104) = 70.2
    scores = compute_scores([{"rule": "R1", "severity": "High"}], ALL_RULES)
    assert scores["NIST"]["score"] == 73.1
    assert scores["ISO"]["score"] == 79.8
    assert scores["PISF"]["score"] == 78.8
    assert scores["COBIT"]["score"] == 70.2