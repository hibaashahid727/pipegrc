from app.detection.rules import check_r1

SAFE_COMMIT_ID = "a" * 40


def _workflow(uses: str) -> dict:
    """Make a small workflow with one step that uses the given action."""
    return {"jobs": {"build": {"steps": [{"uses": uses}]}}}


def test_version_tag_is_flagged():
    # TC03: @v3 can be moved by the owner, so it must be flagged.
    findings = check_r1(_workflow("actions/checkout@v3"))
    assert len(findings) == 1
    assert findings[0]["rule"] == "R1"


def test_full_commit_id_passes():
    # TC04: a full commit ID cannot change, so no finding.
    assert check_r1(_workflow(f"actions/checkout@{SAFE_COMMIT_ID}")) == []


def test_missing_version_is_flagged():
    # No @ at all means no fixed version, so it is flagged.
    findings = check_r1(_workflow("actions/checkout"))
    assert len(findings) == 1


def test_local_action_passes():
    # Local actions in this repository are not checked by R1.
    assert check_r1(_workflow("./.github/actions/deploy")) == []