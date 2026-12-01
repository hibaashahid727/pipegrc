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