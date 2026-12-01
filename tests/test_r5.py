from app.detection.rules import check_r5


def _workflow(top=None, job=None):
    """Make a workflow with one job. A value of None means the block is left out."""
    build = {"steps": [{"run": "npm test"}]}
    if job is not None:
        build["permissions"] = job
    workflow = {"jobs": {"build": build}}
    if top is not None:
        workflow["permissions"] = top
    return workflow


def test_write_all_at_top_is_flagged():
    # TC08: write-all gives the token every write permission.
    findings = check_r5(_workflow(top="write-all"))
    assert len(findings) == 1
    assert findings[0]["severity"] == "Medium"


def test_no_permissions_anywhere_is_flagged():
    # TC08: with no block at all, the default permissions apply.
    assert len(check_r5(_workflow())) == 1


def test_write_all_on_one_job_is_flagged():
    findings = check_r5(_workflow(top={"contents": "read"}, job="write-all"))
    assert len(findings) == 1


def test_narrow_permissions_pass():
    # A job with no block inherits the narrow top-level setting, which is fine.
    assert check_r5(_workflow(top={"contents": "read"})) == []


def test_read_all_passes():
    # Read-only access to everything does not change the repository.
    assert check_r5(_workflow(top="read-all")) == []


def test_empty_permissions_pass():
    # An empty mapping grants no permissions at all.
    assert check_r5(_workflow(top={})) == []