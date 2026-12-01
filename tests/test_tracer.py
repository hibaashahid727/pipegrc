from app.detection.tracer import trace_r3

PR_TITLE = "${{ github.event.pull_request.title }}"


def test_tc06_direct_route_is_reported_with_its_nodes():
    workflow = {"jobs": {"build": {"steps": [{"run": f'echo "{PR_TITLE}"'}]}}}
    findings = trace_r3(workflow)
    assert len(findings) == 1
    assert findings[0]["route"] == [
        "outsider input 'github.event.pull_request.title'",
        "command at 'jobs > build > steps > 0 > run'",
    ]


def test_route_through_job_env_is_reported():
    workflow = {
        "jobs": {
            "build": {
                "env": {"TITLE": PR_TITLE},
                "steps": [{"run": 'echo "${{ env.TITLE }}"'}],
            }
        }
    }
    findings = trace_r3(workflow)
    assert len(findings) == 1
    assert findings[0]["route"][1] == "environment variable TITLE"


def test_route_through_step_output_is_reported():
    workflow = {
        "jobs": {
            "build": {
                "steps": [
                    {"id": "read", "env": {"T": PR_TITLE}, "run": 'echo "t=$T" >> $GITHUB_OUTPUT'},
                    {"run": 'echo "${{ steps.read.outputs.t }}"'},
                ]
            }
        }
    }
    findings = trace_r3(workflow)
    assert len(findings) == 1
    assert findings[0]["location"] == "jobs > build > steps > 1 > run"
    assert findings[0]["route"] == [
        "outsider input 'github.event.pull_request.title'",
        "environment variable T",
        "output of step 'read'",
        "command at 'jobs > build > steps > 1 > run'",
    ]


def test_route_through_job_output_is_reported():
    workflow = {
        "jobs": {
            "read": {
                "steps": [
                    {"id": "get", "env": {"T": PR_TITLE}, "run": 'echo "t=$T" >> $GITHUB_OUTPUT'}
                ],
                "outputs": {"t": "${{ steps.get.outputs.t }}"},
            },
            "use": {
                "needs": "read",
                "steps": [{"run": 'echo "${{ needs.read.outputs.t }}"'}],
            },
        }
    }
    findings = trace_r3(workflow)
    assert len(findings) == 1
    assert "output of job 'read'" in findings[0]["route"]


def test_safe_env_then_shell_variable_passes():
    # The title goes into a variable, and the command reads the variable safely.
    workflow = {"jobs": {"build": {"steps": [{"env": {"TITLE": PR_TITLE}, "run": 'echo "$TITLE"'}]}}}
    assert trace_r3(workflow) == []


def test_trusted_value_passes():
    # The commit ID is set by GitHub, not by an outsider.
    workflow = {"jobs": {"build": {"steps": [{"run": 'echo "${{ github.sha }}"'}]}}}
    assert trace_r3(workflow) == []