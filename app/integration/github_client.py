"""Read-only access to a public GitHub repository's workflow files.

In plain words:
- We ask GitHub for the list of workflow files, then download them in parallel.
- We only send GET requests. Nothing is written back to GitHub.
- A bad address, a missing repository, or an empty folder gives a clear
  message, and no scan is saved.
- A GitHub token is optional. It is read from the GITHUB_TOKEN environment
  variable and sent only to GitHub's API.
"""

import os
import re
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx

from app.detection.parser import WorkflowParseError
from app.pipeline import scan_file
from app.storage.store import load_waivers, save_scan

API_BASE = "https://api.github.com"
WORKFLOW_DIR = ".github/workflows"
TOKEN_ENV = "GITHUB_TOKEN"
# How many workflow files are downloaded at the same time.
MAX_PARALLEL_DOWNLOADS = 8

# Accepts https://github.com/owner/repo, https://github.com/owner/repo.git,
# or owner/repo.
REPO_ADDRESS = re.compile(r"^(?:https://github\.com/)?([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$")


class RepoError(Exception):
    """Raised with a clear message when a repository cannot be scanned."""


def parse_repo_url(url: str) -> tuple[str, str]:
    """Return (owner, repo) from a GitHub address, or raise RepoError."""
    match = REPO_ADDRESS.match(url.strip())
    if not match:
        raise RepoError(f"'{url}' is not a GitHub repository address such as https://github.com/owner/repo")
    owner, repo = match.group(1), match.group(2)
    if owner in (".", "..") or repo in (".", ".."):
        raise RepoError(f"'{url}' is not a GitHub repository address such as https://github.com/owner/repo")
    return owner, repo


def _make_client(client: httpx.Client | None) -> httpx.Client:
    """Use the client given to us, or build one that talks to GitHub's API."""
    if client is not None:
        return client
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    token = os.environ.get(TOKEN_ENV)
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return httpx.Client(base_url=API_BASE, headers=headers, timeout=10.0, follow_redirects=True)


def _check(response: httpx.Response, what: str) -> None:
    """Turn a bad GitHub answer into a clear message."""
    if response.status_code == 200:
        return
    if response.status_code == 404:
        raise RepoError(f"{what} was not found. Check the address and that the repository is public.")
    if response.status_code in (403, 429):
        raise RepoError(
            "GitHub refused the request, most likely because of its rate limit. "
            "Try again later, or set a GITHUB_TOKEN environment variable."
        )
    raise RepoError(f"GitHub returned an unexpected status {response.status_code} while reading {what}.")


def list_workflow_files(owner: str, repo: str, client: httpx.Client) -> list[str]:
    """Return the names of the workflow files in the repository's workflow folder."""
    response = client.get(f"/repos/{owner}/{repo}/contents/{WORKFLOW_DIR}")
    _check(response, f"the workflow folder of {owner}/{repo}")

    entries = response.json()
    if not isinstance(entries, list):
        raise RepoError(f"{owner}/{repo} did not return a list of workflow files.")

    names = [
        entry["name"]
        for entry in entries
        if isinstance(entry, dict)
        and entry.get("type") == "file"
        and str(entry.get("name", "")).endswith((".yml", ".yaml"))
    ]
    if not names:
        raise RepoError(f"{owner}/{repo} has no workflow files in {WORKFLOW_DIR}, so nothing was scanned.")
    return sorted(names)


def download_workflow(owner: str, repo: str, name: str, client: httpx.Client) -> str:
    """Return the text of one workflow file."""
    response = client.get(
        f"/repos/{owner}/{repo}/contents/{WORKFLOW_DIR}/{name}",
        headers={"Accept": "application/vnd.github.raw"},
    )
    _check(response, f"{WORKFLOW_DIR}/{name}")
    return response.text


def scan_repository(url: str, conn: Any, client: httpx.Client | None = None) -> list[dict[str, Any]]:
    """Read a repository's workflow files, scan each one, and save the results.

    Every file is downloaded before anything is saved, so a failure part-way
    through leaves no partial scan in the database.
    """
    owner, repo = parse_repo_url(url)
    repository = f"{owner}/{repo}"
    http = _make_client(client)
    try:
        names = list_workflow_files(owner, repo, http)
        with ThreadPoolExecutor(max_workers=MAX_PARALLEL_DOWNLOADS) as pool:
            texts = list(pool.map(lambda name: download_workflow(owner, repo, name, http), names))
        contents = dict(zip(names, texts))
    except httpx.HTTPError as exc:
        raise RepoError(f"could not reach GitHub ({exc.__class__.__name__}). Check your internet connection.") from exc
    finally:
        if client is None:
            http.close()

    results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory() as folder:
        for name, text in contents.items():
            label = f"{repository}:{WORKFLOW_DIR}/{name}"
            path = Path(folder) / name
            path.write_text(text, encoding="utf-8")
            try:
                result = scan_file(path, repository, load_waivers(conn, repository))
            except WorkflowParseError as exc:
                # An unreadable file is reported, and the other files are still scanned.
                results.append({"file": label, "error": str(exc)})
                continue
            result["file"] = label
            result["id"] = save_scan(conn, repository, label, result["findings"], result["scores"])
            results.append(result)
    return results