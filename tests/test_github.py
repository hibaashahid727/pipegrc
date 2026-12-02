import httpx
import pytest

from app.integration.github_client import RepoError, _make_client, parse_repo_url, scan_repository
from app.storage.store import connect

REPO_URL = "https://github.com/hibaashahid727/pipegrc"
LISTING = "/repos/hibaashahid727/pipegrc/contents/.github/workflows"

WORKFLOW_YAML = """\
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


def fake_github(files=None, status=200, seen=None):
    """Answer like GitHub, using simulated responses instead of the network."""
    files = {} if files is None else files

    def handler(request: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(request)
        if status != 200:
            return httpx.Response(status)
        if request.url.path == LISTING:
            return httpx.Response(200, json=[{"name": n, "type": "file"} for n in files])
        if request.url.path.startswith(LISTING + "/"):
            name = request.url.path[len(LISTING) + 1:]
            if name in files:
                return httpx.Response(200, text=files[name])
        return httpx.Response(404)

    return httpx.Client(transport=httpx.MockTransport(handler), base_url="https://api.github.com")


@pytest.mark.parametrize(
    "address",
    [
        "https://github.com/hibaashahid727/pipegrc",
        "https://github.com/hibaashahid727/pipegrc.git",
        "hibaashahid727/pipegrc",
    ],
)
def test_repository_address_forms_are_understood(address):
    assert parse_repo_url(address) == ("hibaashahid727", "pipegrc")


def test_invalid_address_is_refused(tmp_path):
    conn = connect(tmp_path / "evidence.db")
    with pytest.raises(RepoError, match="not a GitHub repository address"):
        scan_repository("not a url", conn, fake_github({"ci.yml": WORKFLOW_YAML}))
    assert conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 0


def test_tc01_lists_and_reads_workflows_read_only(tmp_path):
    conn = connect(tmp_path / "evidence.db")
    seen = []
    results = scan_repository(REPO_URL, conn, fake_github({"ci.yml": WORKFLOW_YAML}, seen=seen))

    assert len(results) == 1
    assert results[0]["file"] == "hibaashahid727/pipegrc:.github/workflows/ci.yml"
    assert results[0]["findings"][0]["rule"] == "R1"
    # Every request must be a read. Nothing is written back to GitHub.
    assert seen and all(request.method == "GET" for request in seen)
    assert conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 1


def test_tc02_missing_repository_gives_clear_error_and_no_scan(tmp_path):
    conn = connect(tmp_path / "evidence.db")
    with pytest.raises(RepoError, match="was not found"):
        scan_repository("https://github.com/nobody/does-not-exist", conn, fake_github(status=404))
    assert conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 0


def test_repository_without_workflows_creates_no_scan(tmp_path):
    conn = connect(tmp_path / "evidence.db")
    with pytest.raises(RepoError, match="no workflow files"):
        scan_repository(REPO_URL, conn, fake_github({}))
    assert conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 0


def test_rate_limit_gives_clear_message(tmp_path):
    conn = connect(tmp_path / "evidence.db")
    with pytest.raises(RepoError, match="rate limit"):
        scan_repository(REPO_URL, conn, fake_github(status=403))


def test_unparseable_file_is_reported_and_others_still_scanned(tmp_path):
    conn = connect(tmp_path / "evidence.db")
    files = {"bad.yml": "jobs: [unclosed", "ci.yml": WORKFLOW_YAML}
    results = scan_repository(REPO_URL, conn, fake_github(files))

    errors = [item for item in results if "error" in item]
    scans = [item for item in results if "findings" in item]
    assert len(errors) == 1
    assert len(scans) == 1
    assert conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 1


def test_token_is_read_from_environment(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token-for-test")
    http = _make_client(None)
    try:
        assert http.headers["Authorization"] == "Bearer fake-token-for-test"
    finally:
        http.close()
        