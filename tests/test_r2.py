from app.detection.rules import check_r2

# These values are fake on purpose. They are not real credentials.
# The token has the right shape but no valid checksum, so it cannot work.
FAKE_TOKEN = "ghp_" + "F" * 36


def _env_workflow(env: dict) -> dict:
    """Make a small workflow with one step that has the given env block."""
    return {"jobs": {"build": {"steps": [{"env": env}]}}}


def test_plain_password_is_flagged():
    findings = check_r2(_env_workflow({"DB_PASSWORD": "hunter2-fake"}))
    assert len(findings) == 1
    assert findings[0]["severity"] == "Critical"


def test_secret_reference_passes():
    # Reading the value from the secret store is the correct way.
    assert check_r2(_env_workflow({"DB_PASSWORD": "${{ secrets.DB_PASSWORD }}"})) == []


def test_fake_token_is_flagged_and_not_copied():
    findings = check_r2(_env_workflow({"SOMETHING": FAKE_TOKEN}))
    assert len(findings) == 1
    # The finding must never repeat the secret value.
    assert FAKE_TOKEN not in findings[0]["message"]


def test_empty_secret_name_passes():
    assert check_r2(_env_workflow({"API_KEY": ""})) == []


def test_normal_setting_passes():
    assert check_r2(_env_workflow({"NODE_ENV": "production"})) == []
    