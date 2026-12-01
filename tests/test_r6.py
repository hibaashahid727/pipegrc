from app.detection.rules import check_r6


def _workflow(runs_on):
    """Make a workflow with one job that uses the given runs-on value."""
    return {"jobs": {"build": {"runs-on": runs_on, "steps": [{"run": "npm test"}]}}}


def test_self_hosted_name_is_flagged():
    findings = check_r6(_workflow("self-hosted"))
    assert len(findings) == 1
    assert findings[0]["severity"] == "Medium"


def test_hosted_name_passes():
    assert check_r6(_workflow("ubuntu-latest")) == []


def test_self_hosted_in_label_list_is_flagged():
    assert len(check_r6(_workflow(["self-hosted", "linux"]))) == 1


def test_self_hosted_in_labels_mapping_is_flagged():
    assert len(check_r6(_workflow({"labels": ["self-hosted", "linux"]}))) == 1


def test_hosted_labels_mapping_passes():
    assert check_r6(_workflow({"labels": ["ubuntu-latest"]})) == []


def test_job_without_runs_on_passes():
    assert check_r6({"jobs": {"build": {"steps": []}}}) == []