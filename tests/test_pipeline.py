from pathlib import Path

from app.grc.scorer import FAIL, NOT_ASSESSABLE, PASS
from app.pipeline import count_statuses, scan_file

FIXTURES = Path(__file__).parent / "fixtures"


def test_unpinned_fixture_is_flagged_by_r1():
    result = scan_file(FIXTURES / "r1_unpinned.yml")
    rules_found = {finding["rule"] for finding in result["findings"]}
    assert "R1" in rules_found


def test_all_four_frameworks_get_a_result():
    result = scan_file(FIXTURES / "r1_unpinned.yml")
    assert set(result["scores"]) == {"NIST", "ISO", "PISF", "COBIT"}


def test_count_statuses_adds_up():
    counts = count_statuses({"A": PASS, "B": FAIL, "C": NOT_ASSESSABLE, "D": NOT_ASSESSABLE})
    assert counts == {PASS: 1, FAIL: 1, NOT_ASSESSABLE: 2}