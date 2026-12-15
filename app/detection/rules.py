"""Rule R1: every third-party action must be pinned to an exact commit.

A tag like @v3 can be moved by its owner to different code at any time.
A full 40-character commit ID cannot be changed, so it is safe.
"""

import re
from typing import Any

RULE_ID = "R1"
SEVERITY = "High"

# A full commit ID is exactly 40 lowercase letters or digits (0-9, a-f).
FULL_COMMIT_ID = re.compile(r"^[0-9a-f]{40}$")


def _is_pinned(uses: str) -> bool:
    """Return True if this action reference is safe, False if it should be flagged."""
    # Local actions come from this same repository, so this rule doesn't check them.
    if uses.startswith("./"):
        return True
    # Docker images are not checked by this rule.
    if uses.startswith("docker://"):
        return True
    # No "@" means no version at all, so it can't be pinned.
    if "@" not in uses:
        return False
    ref = uses.rsplit("@", 1)[1]
    return FULL_COMMIT_ID.match(ref) is not None


def _finding(job: str, step: int | None, uses: str) -> dict[str, Any]:
    """Build one finding that explains what is wrong and how to fix it."""
    where = f"job '{job}'" if step is None else f"job '{job}', step {step + 1}"
    return {
        "rule": RULE_ID,
        "severity": SEVERITY,
        "job": job,
        "step": step,
        "location": f"jobs > {job}" if step is None else f"jobs > {job} > steps > {step}",
        "uses": uses,
        "message": f"{where} uses '{uses}', which is not pinned to a full commit ID.",
        "fix": "Replace the version tag with the full 40-character commit ID of the version you reviewed.",
    }


def check_r1(workflow: dict[str, Any]) -> list[dict[str, Any]]:
    """Return one finding for every action reference that is not pinned."""
    findings = []
    jobs = workflow.get("jobs") or {}

    for job_name, job in jobs.items():
        if not isinstance(job, dict):
            continue

        # A whole job can also call a reusable workflow with "uses".
        job_uses = job.get("uses")
        if isinstance(job_uses, str) and not _is_pinned(job_uses):
            findings.append(_finding(job_name, None, job_uses))

        # Each step can also have "uses".
        for index, step in enumerate(job.get("steps") or []):
            if not isinstance(step, dict):
                continue
            step_uses = step.get("uses")
            if isinstance(step_uses, str) and not _is_pinned(step_uses):
                findings.append(_finding(job_name, index, step_uses))

    return findings 

# ---------------------------------------------------------------
# Rule R2: secrets must not be typed directly into workflow files.
#
# A password or token written in plain text can be read by anyone who
# can see the file. Secrets belong in GitHub's encrypted secret store,
# which the workflow reads with ${{ secrets.NAME }}.
# ---------------------------------------------------------------

R2_RULE_ID = "R2"
R2_SEVERITY = "Critical"

# Key names that usually hold a secret, such as DB_PASSWORD or api_key.
SECRET_KEY_NAME = re.compile(r"(password|passwd|secret|token|api[_-]?key)", re.IGNORECASE)

# GitHub personal access tokens start with "ghp_" followed by 36 letters or digits.
GITHUB_TOKEN = re.compile(r"ghp_[A-Za-z0-9]{36}")


def _is_secret_reference(value: str) -> bool:
    """A value like ${{ secrets.NAME }} points to the secret store, so it is safe."""
    return "${{" in value


def _is_secret_value(key: str, value: str) -> bool:
    """Return True if this key/value pair holds a secret typed in plain text."""
    if _is_secret_reference(value) or value.strip() == "":
        return False
    if GITHUB_TOKEN.search(value):
        return True
    return SECRET_KEY_NAME.search(key) is not None and value.strip().lower() not in ("read", "write", "none")


def _walk_for_secrets(node: Any, path: list[str], found: list[tuple[list[str], str]]) -> None:
    """Visit every part of the workflow and record suspicious string values."""
    if isinstance(node, dict):
        for key, value in node.items():
            here = path + [str(key)]
            if isinstance(value, str):
                if _is_secret_value(str(key), value):
                    found.append((here, value))
            else:
                _walk_for_secrets(value, here, found)
    elif isinstance(node, list):
        for index, item in enumerate(node):
            _walk_for_secrets(item, path + [str(index)], found)


def check_r2(workflow: dict[str, Any]) -> list[dict[str, Any]]:
    """Return one finding for every secret typed directly into the workflow."""
    found: list[tuple[list[str], str]] = []
    _walk_for_secrets(workflow, [], found)

    findings = []
    for path, _value in found:
        # The secret value itself is never copied into the finding, so the
        # report cannot leak it.
        location = " > ".join(path)
        findings.append(
            {
                "rule": R2_RULE_ID,
                "severity": R2_SEVERITY,
                "location": location,
                "message": f"A secret appears to be typed directly at '{location}'.",
                "fix": "Store the value in GitHub's secret store and reference it as ${{ secrets.NAME }}.",
            }
        )
    return findings

# ---------------------------------------------------------------
# Rule R3: text from outsiders must not be pasted into a command.
#
# Some values are typed by people outside the project, such as the
# title of a pull request. If a "run:" command contains such a value
# directly, the outsider can hide extra commands inside it.
# Passing the value through an "env:" variable is the safe way.
# ---------------------------------------------------------------

R3_RULE_ID = "R3"
R3_SEVERITY = "Critical"

# Values that anyone outside the project can set.
UNTRUSTED_INPUTS = [
    "github.event.issue.title",
    "github.event.issue.body",
    "github.event.pull_request.title",
    "github.event.pull_request.body",
    "github.event.comment.body",
    "github.event.review.body",
    "github.event.review_comment.body",
    "github.event.pages",
    "github.event.commits",
    "github.event.head_commit.message",
    "github.event.head_commit.author.name",
    "github.event.head_commit.author.email",
    "github.head_ref",
]

# Finds every ${{ ... }} expression written inside a command.
EXPRESSION = re.compile(r"\$\{\{\s*(.*?)\s*\}\}")


def _is_untrusted(expression: str) -> bool:
    """Return True if the expression reads one of the outsider-controlled values."""
    for source in UNTRUSTED_INPUTS:
        # Match the exact name, or a deeper part of it such as commits[0].message.
        if expression == source or expression.startswith((source + ".", source + "[")):
            return True
    return False


def check_r3(workflow: dict[str, Any]) -> list[dict[str, Any]]:
    """Return one finding for every outsider-controlled value pasted into a command."""
    findings = []
    jobs = workflow.get("jobs") or {}

    for job_name, job in jobs.items():
        if not isinstance(job, dict):
            continue
        for index, step in enumerate(job.get("steps") or []):
            if not isinstance(step, dict):
                continue
            command = step.get("run")
            if not isinstance(command, str):
                continue
            for match in EXPRESSION.finditer(command):
                expression = match.group(1)
                if _is_untrusted(expression):
                    location = f"jobs > {job_name} > steps > {index} > run"
                    findings.append(
                        {
                            "rule": R3_RULE_ID,
                            "severity": R3_SEVERITY,
                            "location": location,
                            "message": f"'{location}' pastes the outsider-controlled value '{expression}' directly into a command.",
                            "fix": "Pass the value through an env: variable, then read it in the command as a shell variable, such as \"$TITLE\".",
                        }
                    )
    return findings

# ---------------------------------------------------------------
# Rule R4: never download an outsider's pull request code into a
# workflow that has access to secrets.
#
# The pull_request_target trigger runs with the repository's secrets,
# even when the pull request comes from a stranger. If the workflow
# then checks out that stranger's code, the stranger's code can read
# the secrets.
# ---------------------------------------------------------------

R4_RULE_ID = "R4"
R4_SEVERITY = "Critical"

# The trigger that runs with access to secrets for outside contributors.
PRIVILEGED_TRIGGER = "pull_request_target"

# Values that point at the outsider's pull request code.
PR_CODE_REFERENCE = re.compile(r"github\.(event\.pull_request\.head|head_ref)")


def _has_privileged_trigger(workflow: dict[str, Any]) -> bool:
    """Return True if the workflow runs on pull_request_target.

    The trigger can be written as one name, a list of names, or a mapping.
    """
    trigger = workflow.get("on")
    if isinstance(trigger, str):
        return trigger == PRIVILEGED_TRIGGER
    if isinstance(trigger, list):
        return PRIVILEGED_TRIGGER in trigger
    if isinstance(trigger, dict):
        return PRIVILEGED_TRIGGER in trigger
    return False


def _checks_out_pr_code(step: dict[str, Any]) -> bool:
    """Return True if this step downloads the outsider's pull request code."""
    uses = step.get("uses")
    if not isinstance(uses, str) or not uses.startswith("actions/checkout"):
        return False
    with_block = step.get("with") or {}
    if not isinstance(with_block, dict):
        return False
    for key in ("ref", "repository"):
        value = with_block.get(key)
        if isinstance(value, str) and PR_CODE_REFERENCE.search(value):
            return True
    return False


def check_r4(workflow: dict[str, Any]) -> list[dict[str, Any]]:
    """Return one finding for every step that downloads outsider code into a privileged run."""
    # Without the risky trigger, this rule has nothing to say.
    if not _has_privileged_trigger(workflow):
        return []

    findings = []
    jobs = workflow.get("jobs") or {}
    for job_name, job in jobs.items():
        if not isinstance(job, dict):
            continue
        for index, step in enumerate(job.get("steps") or []):
            if isinstance(step, dict) and _checks_out_pr_code(step):
                location = f"jobs > {job_name} > steps > {index}"
                findings.append(
                    {
                        "rule": R4_RULE_ID,
                        "severity": R4_SEVERITY,
                        "location": location,
                        "message": f"'{location}' downloads outsider pull request code into a run that has access to secrets.",
                        "fix": "Use the pull_request trigger instead, or do not check out the pull request's code in this workflow.",
                    }
                )
    return findings

# ---------------------------------------------------------------
# Rule R5: a workflow should ask only for the permissions it needs.
#
# A workflow token can change code, issues, and settings in the
# repository. "write-all" gives it every write permission, and a
# missing permissions block falls back to the repository's default,
# which may also be broad. Either way, one bug or one stolen step
# can do more damage than necessary.
# ---------------------------------------------------------------

R5_RULE_ID = "R5"
R5_SEVERITY = "Medium"


def _is_write_all(value: Any) -> bool:
    """Return True if the permissions value grants write access to everything."""
    return isinstance(value, str) and value.strip() == "write-all"


def _r5_finding(location: str, reason: str) -> dict[str, Any]:
    """Build one finding that explains the problem and how to fix it."""
    return {
        "rule": R5_RULE_ID,
        "severity": R5_SEVERITY,
        "location": location,
        "message": f"'{location}' {reason}.",
        "fix": "Set permissions to the least the workflow needs, such as 'contents: read', and grant write access only to the scopes it uses.",
    }


def check_r5(workflow: dict[str, Any]) -> list[dict[str, Any]]:
    """Return one finding for every over-broad or missing permissions setting."""
    findings = []
    top_level = workflow.get("permissions")

    if _is_write_all(top_level):
        findings.append(_r5_finding("permissions", "gives write access to everything"))

    jobs = workflow.get("jobs") or {}
    for job_name, job in jobs.items():
        if not isinstance(job, dict):
            continue
        job_level = job.get("permissions")
        location = f"jobs > {job_name}"

        if _is_write_all(job_level):
            findings.append(_r5_finding(f"{location} > permissions", "gives write access to everything"))
        elif job_level is None and top_level is None:
            # A job inherits the top-level block. If neither sets one, the
            # repository's default applies, which may be broad.
            findings.append(
                _r5_finding(
                    location,
                    "has no permissions block, so it uses the repository's default token permissions, which may be broad",
                )
            )
    return findings

# ---------------------------------------------------------------
# Rule R6: jobs that run on self-hosted machines need extra care.
#
# GitHub normally runs a job on a clean machine that is wiped after
# use. A self-hosted runner is a machine you own. If it stays
# connected and is reused, leftovers from one job can affect later
# jobs. Flagging these jobs lets the team check that each one is
# necessary and properly isolated.
# ---------------------------------------------------------------

R6_RULE_ID = "R6"
R6_SEVERITY = "Medium"
SELF_HOSTED_LABEL = "self-hosted"


def _runs_on_self_hosted(runs_on: Any) -> bool:
    """Return True if a runs-on value asks for a self-hosted machine.

    runs-on can be one name, a list of labels, or a mapping with a labels key.
    """
    if isinstance(runs_on, str):
        return runs_on.strip() == SELF_HOSTED_LABEL
    if isinstance(runs_on, list):
        return SELF_HOSTED_LABEL in runs_on
    if isinstance(runs_on, dict):
        labels = runs_on.get("labels")
        if isinstance(labels, str):
            return labels.strip() == SELF_HOSTED_LABEL
        if isinstance(labels, list):
            return SELF_HOSTED_LABEL in labels
    return False


def check_r6(workflow: dict[str, Any]) -> list[dict[str, Any]]:
    """Return one finding for every job that runs on a self-hosted machine."""
    findings = []
    jobs = workflow.get("jobs") or {}
    for job_name, job in jobs.items():
        if not isinstance(job, dict):
            continue
        if _runs_on_self_hosted(job.get("runs-on")):
            location = f"jobs > {job_name} > runs-on"
            findings.append(
                {
                    "rule": R6_RULE_ID,
                    "severity": R6_SEVERITY,
                    "location": location,
                    "message": f"'{location}' runs this job on a self-hosted machine.",
                    "fix": "Use a GitHub-hosted runner unless the job truly needs your own machine. If you keep self-hosted runners, use single-use (ephemeral) runners and never run them for untrusted pull requests.",
                }
            )
    return findings

# ---------------------------------------------------------------
# Rule R7: never download a script and run it in the same step.
#
# A command like "curl ... | bash" runs whatever the server sends,
# without anyone reading it first. If the server is compromised or
# the address changes, the pipeline runs code nobody reviewed.
# Downloading to a file first lets a reviewer check it.
# ---------------------------------------------------------------

R7_RULE_ID = "R7"
R7_SEVERITY = "High"

# Pattern 1: curl or wget output is piped straight into a shell or interpreter.
PIPE_TO_INTERPRETER = re.compile(
    r"\b(curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(sh|bash|zsh|python3?|node)\b"
)

# Pattern 2: a shell runs a downloaded script through process substitution,
# such as: bash <(curl -s https://example.com/run.sh)
PROCESS_SUBSTITUTION = re.compile(
    r"\b(sh|bash|zsh)\s+<\(\s*(curl|wget)\b"
)


def _downloads_and_runs(command: str) -> bool:
    """Return True if the command runs a downloaded script without saving it first."""
    return bool(PIPE_TO_INTERPRETER.search(command) or PROCESS_SUBSTITUTION.search(command))


def check_r7(workflow: dict[str, Any]) -> list[dict[str, Any]]:
    """Return one finding for every run: command that downloads and runs code."""
    findings = []
    jobs = workflow.get("jobs") or {}
    for job_name, job in jobs.items():
        if not isinstance(job, dict):
            continue
        for index, step in enumerate(job.get("steps") or []):
            if not isinstance(step, dict):
                continue
            command = step.get("run")
            if isinstance(command, str) and _downloads_and_runs(command):
                location = f"jobs > {job_name} > steps > {index} > run"
                findings.append(
                    {
                        "rule": R7_RULE_ID,
                        "severity": R7_SEVERITY,
                        "location": location,
                        "message": f"'{location}' downloads a script and runs it immediately, without review.",
                        "fix": "Download the file to a known location, check its checksum or signature, then run it in a separate step.",
                    }
                )
    return findings
