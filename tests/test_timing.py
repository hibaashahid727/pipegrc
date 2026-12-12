import statistics

import httpx

from app import validation_run
from app.integration import github_client
from app.integration.github_client import RepoError
from app.storage.store import connect
from app.validation_run import FRAMEWORKS, mark_typical, scan_one

REPO_URL = "https://github.com/hibaashahid727/pipegrc"
LISTING = "/repos/hibaashahid727/pipegrc/contents/.github/workflows"

WORKFLOW = """\
name: r1-unpinned-action
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
"""


def fake_results(files):
    """Make the result of one scan of a repository with the given number of workflow files."""
    results = []
    for index in range(files):
        scores = {fw: {"score": 100.0, "controls": {"A": "PASS"}} for fw in FRAMEWORKS}
        results.append({"file": f"file{index}.yml", "findings": [], "scores": scores})
    return results


def fake_github(files):
    """Answer like GitHub, using simulated responses instead of the network."""

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == LISTING:
            return httpx.Response(200, json=[{"name": n, "type": "file"} for n in files])
        if path.startswith(LISTING + "/"):
            name = path[len(LISTING) + 1:]
            if name in files:
                return httpx.Response(200, text=files[name])
        return httpx.Response(404)

    return httpx.Client(transport=httpx.MockTransport(handler), base_url="https://api.github.com")


def test_median_is_taken_over_every_run(monkeypatch):
    monkeypatch.setattr(validation_run, "scan_repository", lambda url, conn: fake_results(2))
    row = scan_one(REPO_URL, None, runs=3)
    times = [row["run1_seconds"], row["run2_seconds"], row["run3_seconds"]]
    assert row["median_seconds"] == round(statistics.median(times), 2)
    assert row["run4_seconds"] == 0.0
    assert row["files"] == 2


def test_a_repository_that_fails_is_reported_not_timed(monkeypatch):
    def refuse(url, conn):
        raise RepoError("was not found")

    monkeypatch.setattr(validation_run, "scan_repository", refuse)
    row = scan_one(REPO_URL, None, runs=2)
    assert "was not found" in row["error"]
    assert row["median_seconds"] == 0.0


def test_typical_means_at_or_below_median_file_count():
    rows = [{"error": "", "files": n, "typical": ""} for n in (2, 4, 6, 8)]
    cutoff = mark_typical(rows)
    assert cutoff == 5.0
    assert [row["typical"] for row in rows] == ["yes", "yes", "no", "no"]


def test_parallel_downloads_keep_every_file_under_its_own_name(tmp_path):
    files = {f"workflow{i}.yml": WORKFLOW for i in range(6)}
    conn = connect(tmp_path / "evidence.db")
    results = github_client.scan_repository(REPO_URL, conn, fake_github(files))
    names = sorted(item["file"].rsplit("/", 1)[-1] for item in results)
    assert names == sorted(files)