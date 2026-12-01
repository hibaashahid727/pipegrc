from app.detection.rules import check_r4

PR_HEAD = {"ref": "${{ github.event.pull_request.head.sha }}"}


def _workflow(trigger, with_block=None):
    """Make a workflow with the given trigger and one checkout step."""
    step = {"uses": "actions/checkout@v4"}
    if with_block is not None:
        step["with"] = with_block
    return {"on": trigger, "jobs": {"build": {"steps": [step]}}}


def test_outsider_code_under_pull_request_target_is_flagged():
    findings = check_r4(_workflow("pull_request_target", PR_HEAD))
    assert len(findings) == 1
    assert findings[0]["severity"] == "Critical"


def test_default_checkout_under_pull_request_target_passes():
    # With no ref, the checkout uses the base branch, which is trusted code.
    assert check_r4(_workflow("pull_request_target")) == []


def test_outsider_code_under_normal_pull_request_passes():
    # A normal pull_request run gets no secrets for outside contributors.
    assert check_r4(_workflow("pull_request", PR_HEAD)) == []


def test_trigger_inside_a_list_is_flagged():
    assert len(check_r4(_workflow(["push", "pull_request_target"], PR_HEAD))) == 1


def test_trigger_written_as_a_mapping_is_flagged():
    trigger = {"pull_request_target": {"types": ["opened"]}}
    assert len(check_r4(_workflow(trigger, PR_HEAD))) == 1
    