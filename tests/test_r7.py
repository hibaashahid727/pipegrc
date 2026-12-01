from app.detection.rules import check_r7


def _step_workflow(command):
    """Make a small workflow with one step that runs the given command."""
    return {"jobs": {"build": {"steps": [{"run": command}]}}}


def test_curl_piped_to_bash_is_flagged():
    findings = check_r7(_step_workflow("curl -fsSL https://example.com/install.sh | bash"))
    assert len(findings) == 1
    assert findings[0]["severity"] == "High"


def test_wget_piped_to_sudo_sh_is_flagged():
    assert len(check_r7(_step_workflow("wget -qO- https://example.com/setup | sudo sh"))) == 1


def test_process_substitution_is_flagged():
    assert len(check_r7(_step_workflow("bash <(curl -s https://example.com/run.sh)"))) == 1


def test_download_to_file_passes():
    # Saving the file first lets a reviewer inspect it, so this is not flagged.
    assert check_r7(_step_workflow("curl -fsSL -o tool.tar.gz https://example.com/tool.tar.gz")) == []


def test_download_piped_to_jq_passes():
    # jq reads JSON; it does not run the downloaded content as code.
    assert check_r7(_step_workflow("curl -s https://api.example.com/data | jq .name")) == []


def test_normal_command_passes():
    assert check_r7(_step_workflow("npm test")) == []
    