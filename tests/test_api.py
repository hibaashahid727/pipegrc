import json

import httpx
from fastapi.testclient import TestClient

from app.api import routes
from app.integration import github_client
from app.pipeline import finding_key
from app.storage.store import connect

REPO_URL = "https://github.com/hibaashahid727/pipegrc"
REPO = "hibaashahid727/pipegrc"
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


def make_client(tmp_path, monkeypatch):
    """Point the API at a temporary database and a simulated GitHub."""
    monkeypatch.setattr(routes, "DATABASE_PATH", tmp_path / "evidence.db")
    monkeypatch.setattr(github_client, "_make_client", lambda client=None: fake_github({"ci.yml": WORKFLOW}))
    return TestClient(routes.app)


def test_scan_saves_and_returns_an_id(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    response = client.post("/api/scan", json={"url": REPO_URL})
    assert response.status_code == 200
    body = response.json()
    assert body[0]["id"] == 1
    assert body[0]["problems"] == 1


def test_read_scan_returns_findings_and_scores(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    client.post("/api/scan", json={"url": REPO_URL})
    body = client.get("/api/scans/1").json()
    assert body["findings"][0]["rule"] == "R1"
    assert set(body["scores"]) == {"NIST", "ISO", "PISF", "COBIT"}


def test_unknown_scan_is_404(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    assert client.get("/api/scans/999").status_code == 404


def test_bad_url_is_400(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    response = client.post("/api/scan", json={"url": "not a url"})
    assert response.status_code == 400
    assert "not a GitHub repository address" in response.json()["detail"]


def test_blank_justification_is_refused(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    response = client.post(
        "/api/waivers",
        json={"repository": REPO, "finding_key": "R1: x", "justification": "   ", "author": "alice"},
    )
    assert response.status_code == 400
    conn = connect(tmp_path / "evidence.db")
    assert conn.execute("SELECT COUNT(*) FROM waivers").fetchone()[0] == 0


def test_accepted_risk_applies_to_the_next_scan(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    client.post("/api/scan", json={"url": REPO_URL})
    first = client.get("/api/scans/1").json()
    key = finding_key(first["findings"][0])

    accepted = client.post(
        "/api/waivers",
        json={"repository": REPO, "finding_key": key, "justification": "Reviewed; pinning is planned.", "author": "alice"},
    )
    assert accepted.status_code == 201

    client.post("/api/scan", json={"url": REPO_URL})
    second = client.get("/api/scans/2").json()
    assert second["findings"][0]["waived"] is True
    assert second["scores"]["NIST"]["score"] == 100.0
    # The first scan is unchanged: history is never rewritten.
    assert client.get("/api/scans/1").json()["findings"][0]["waived"] is False


def test_history_lists_scans_oldest_first(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    client.post("/api/scan", json={"url": REPO_URL})
    client.post("/api/scan", json={"url": REPO_URL})
    history = client.get("/api/history", params={"repository": REPO}).json()
    assert [item["id"] for item in history] == [1, 2]
    assert history[0]["scores"]["NIST"] == 73.1


def test_export_formats_are_downloadable(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    client.post("/api/scan", json={"url": REPO_URL})

    as_json = client.get("/api/export/1", params={"format": "json"})
    assert as_json.status_code == 200
    assert "NIST" in json.loads(as_json.content)["scores"]

    as_sarif = client.get("/api/export/1", params={"format": "sarif"})
    assert json.loads(as_sarif.content)["version"] == "2.1.0"

    as_pdf = client.get("/api/export/1", params={"format": "pdf"})
    assert as_pdf.status_code == 200
    assert as_pdf.content.startswith(b"%PDF")


def test_unknown_export_format_is_refused(tmp_path, monkeypatch):
    client = make_client(tmp_path, monkeypatch)
    client.post("/api/scan", json={"url": REPO_URL})
    assert client.get("/api/export/1", params={"format": "xml"}).status_code == 400