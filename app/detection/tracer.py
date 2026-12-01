"""Rule R3, traced: follow an outsider-controlled value to the command that runs it.

In plain words:
A value typed by an outsider can travel through a workflow. It can be
stored in an environment variable, written to a step's output, passed to
a later job, and finally pasted into a command. The simple R3 check only
looks at the last step. This module follows the whole route and reports it.

How it works:
1. Build a graph. Each place a value can sit is a node: an outsider source,
   an environment variable, a step output, a job output, or a command.
2. Draw an arrow from A to B when a value in A flows into B.
3. Start a depth-first search (DFS) at every outsider source. Each time the
   search reaches a command that uses the value unsafely, record the route.
"""

import re
from typing import Any

from app.detection.rules import EXPRESSION, R3_RULE_ID, R3_SEVERITY, _is_untrusted

# A shell variable such as $TITLE or ${TITLE}, read inside a run: command.
SHELL_VARIABLE = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?")

# Expressions that read another step's or another job's output.
STEP_OUTPUT = re.compile(r"steps\.([A-Za-z0-9_-]+)\.outputs\b")
JOB_OUTPUT = re.compile(r"needs\.([A-Za-z0-9_-]+)\.outputs\b")

FIX = (
    "Pass the value through an env: variable, then read it in the command "
    'as a shell variable, such as "$TITLE".'
)


def _node_for_expression(expression: str) -> str | None:
    """Map an expression such as env.TITLE to a node in the graph, or None if it is not tracked."""
    expression = expression.strip()
    if _is_untrusted(expression):
        return f"source:{expression}"
    if expression.startswith("env."):
        return f"env:{expression[len('env.'):]}"
    step = STEP_OUTPUT.match(expression)
    if step:
        return f"output:{step.group(1)}"
    job = JOB_OUTPUT.match(expression)
    if job:
        return f"joboutput:{job.group(1)}"
    return None


def _expression_reads(text: str) -> set[str]:
    """Return the nodes that the ${{ ... }} expressions in this text read."""
    nodes: set[str] = set()
    for match in EXPRESSION.finditer(text):
        node = _node_for_expression(match.group(1))
        if node is not None:
            nodes.add(node)
    return nodes


def _shell_reads(command: str, env_names: set[str]) -> set[str]:
    """Return the environment variables that a command reads as shell variables."""
    return {f"env:{name}" for name in SHELL_VARIABLE.findall(command) if name in env_names}


def _env_blocks(workflow: dict[str, Any]) -> list[dict[str, Any]]:
    """Return every env: mapping in the workflow: top level, per job, and per step."""
    blocks: list[dict[str, Any]] = []
    if isinstance(workflow.get("env"), dict):
        blocks.append(workflow["env"])
    for job in (workflow.get("jobs") or {}).values():
        if not isinstance(job, dict):
            continue
        if isinstance(job.get("env"), dict):
            blocks.append(job["env"])
        for step in job.get("steps") or []:
            if isinstance(step, dict) and isinstance(step.get("env"), dict):
                blocks.append(step["env"])
    return blocks


def build_graph(workflow: dict[str, Any]) -> tuple[dict[str, set[str]], dict[str, str]]:
    """Return the arrows of the graph, and the command locations that are sinks."""
    edges: dict[str, set[str]] = {}
    sinks: dict[str, str] = {}

    def link(source: str, target: str) -> None:
        edges.setdefault(source, set()).add(target)

    env_names: set[str] = set()
    for block in _env_blocks(workflow):
        env_names.update(str(name) for name in block)

    # An environment variable receives whatever its value reads.
    for block in _env_blocks(workflow):
        for name, value in block.items():
            if isinstance(value, str):
                for node in _expression_reads(value):
                    link(node, f"env:{name}")

    for job_name, job in (workflow.get("jobs") or {}).items():
        if not isinstance(job, dict):
            continue

        for index, step in enumerate(job.get("steps") or []):
            if not isinstance(step, dict) or not isinstance(step.get("run"), str):
                continue
            command = step["run"]
            location = f"jobs > {job_name} > steps > {index} > run"

            # An expression pasted directly into a command makes that command a sink.
            for node in _expression_reads(command):
                sink = f"sink:{location}"
                link(node, sink)
                sinks[sink] = location

            # If the command writes a step output, that output receives everything it reads.
            step_id = step.get("id")
            if isinstance(step_id, str) and "GITHUB_OUTPUT" in command:
                reads = _expression_reads(command) | _shell_reads(command, env_names)
                for node in reads:
                    link(node, f"output:{step_id}")

        # A job output receives whatever its value reads.
        outputs = job.get("outputs")
        if isinstance(outputs, dict):
            for value in outputs.values():
                if isinstance(value, str):
                    for node in _expression_reads(value):
                        link(node, f"joboutput:{job_name}")

    return edges, sinks


def _routes(node: str, edges: dict[str, set[str]], route: list[str], found: list[list[str]]) -> None:
    """Depth-first search: follow arrows from a node, and record each route that reaches a command."""
    if node.startswith("sink:"):
        found.append(route)
        return
    for target in sorted(edges.get(node, set())):
        if target not in route:
            _routes(target, edges, route + [target], found)


def _describe(node: str) -> str:
    """Turn a graph node into words a reader can follow."""
    kind, _, name = node.partition(":")
    if kind == "source":
        return f"outsider input '{name}'"
    if kind == "env":
        return f"environment variable {name}"
    if kind == "output":
        return f"output of step '{name}'"
    if kind == "joboutput":
        return f"output of job '{name}'"
    return f"command at '{name}'"


def trace_r3(workflow: dict[str, Any]) -> list[dict[str, Any]]:
    """Return one finding per command that runs an outsider-controlled value, with its route."""
    edges, sinks = build_graph(workflow)

    # For each command, keep the shortest route from any outsider source.
    shortest: dict[str, list[str]] = {}
    for source in sorted(node for node in edges if node.startswith("source:")):
        found: list[list[str]] = []
        _routes(source, edges, [source], found)
        for route in found:
            sink = route[-1]
            if sink not in shortest or len(route) < len(shortest[sink]):
                shortest[sink] = route

    findings = []
    for sink, route in sorted(shortest.items()):
        location = sinks[sink]
        chain = [_describe(node) for node in route]
        findings.append(
            {
                "rule": R3_RULE_ID,
                "severity": R3_SEVERITY,
                "location": location,
                "route": chain,
                "message": f"'{location}' runs an outsider-controlled value. Route: {' -> '.join(chain)}.",
                "fix": FIX,
            }
        )
    return findings