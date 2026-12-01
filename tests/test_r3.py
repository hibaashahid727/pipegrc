from app.detection.rules import check_r3


def _step_workflow(step: dict) -> dict:
    """Make a small workflow with one step."""
    return {"jobs": {"build": {"steps": [step]}}}


def test_pr_title_pasted_into_command_is_flagged():
    # Dangerous: an outsider's title becomes part of the command text.
    step = {"run": 'echo "${{ github.event.pull_request.title }}"'}
    findings = check_r3(_step_workflow(step))
    assert len(findings) == 1
    assert findings[0]["severity"] == "Critical"


def test_title_passed_through_env_is_safe():
    # Safe: the title goes into a variable, and the command only reads the variable.
    step = {
        "env": {"TITLE": "${{ github.event.pull_request.title }}"},
        "run": 'echo "$TITLE"',
    }
    assert check_r3(_step_workflow(step)) == []


def test_trusted_value_passes():
    # The commit ID is set by GitHub, not by an outsider.
    step = {"run": 'echo "${{ github.sha }}"'}
    assert check_r3(_step_workflow(step)) == []


def test_indexed_commit_message_is_flagged():
    # Commit messages are written by outsiders too, including list items.
    step = {"run": 'echo "${{ github.event.commits[0].message }}"'}
    assert len(check_r3(_step_workflow(step))) == 1


def test_command_without_expressions_passes():
    assert check_r3(_step_workflow({"run": "npm test"})) == []
    