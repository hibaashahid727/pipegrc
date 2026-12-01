from app.grc.scorer import FAIL, NOT_ASSESSABLE, PASS, compute_scores

ALL_RULES = {"R1", "R2", "R3", "R4", "R5", "R6", "R7"}
R1_FINDING = [{"rule": "R1", "severity": "High"}]


def test_unchecked_rules_never_count_as_pass():
    # R7 was never run, so "CSF GV.SC" cannot be marked as a pass.
    result = compute_scores([], {"R1", "R2"})
    assert result["NIST"]["controls"]["CSF GV.SC"] == NOT_ASSESSABLE


def test_clean_scan_of_all_rules_scores_100():
    result = compute_scores([], ALL_RULES)
    assert result["NIST"]["score"] == 100.0


def test_failed_rule_fails_its_controls():
    result = compute_scores(R1_FINDING, ALL_RULES)
    assert result["NIST"]["controls"]["CSF GV.SC"] == FAIL
    assert result["NIST"]["score"] < 100.0


def test_frameworks_get_different_scores():
    result = compute_scores(R1_FINDING, ALL_RULES)
    assert result["NIST"]["score"] != result["ISO"]["score"]


def test_cobit_edm01_is_not_assessable():
    result = compute_scores([], ALL_RULES)
    assert result["COBIT"]["controls"]["EDM01"] == NOT_ASSESSABLE