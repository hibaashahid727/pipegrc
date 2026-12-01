"""Parse GitHub Actions workflow files into a normalized Python dictionary."""

from pathlib import Path
from typing import Any

import yaml


class WorkflowParseError(Exception):
    """Raised when a workflow file cannot be read or is not valid YAML."""


def _normalize_triggers(data: dict[str, Any]) -> dict[str, Any]:
    # PyYAML follows YAML 1.1, which reads a bare `on` as the boolean True.
    # GitHub uses `on:` as the trigger key, so restore it.
    if True in data and "on" not in data:
        data["on"] = data.pop(True)
    return data


def parse_workflow(path: str | Path) -> dict[str, Any]:
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise WorkflowParseError(f"cannot read {path}: {exc}") from exc

    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise WorkflowParseError(f"invalid YAML in {path}: {exc}") from exc

    if not isinstance(data, dict):
        raise WorkflowParseError(f"{path} is not a workflow mapping")

    data = _normalize_triggers(data)
    return {
        "path": str(path),
        "name": data.get("name", path.name),
        "on": data.get("on"),
        "permissions": data.get("permissions"),
        "jobs": data.get("jobs") or {},
    }
