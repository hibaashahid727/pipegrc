from pathlib import Path

from fastapi.testclient import TestClient

from app.api import check, routes

FIXTURES = Path(__file__).parent / "fixtures"


def test_uploaded_file_is_scanned_and_scores_returned():
    client = TestClient(routes.app)
    data = (FIXTURES / "r1_unpinned.yml").read_bytes()
    response = client.post("/api/check", files={"file": ("ci.yml", data, "text/yaml")})
    assert response.status_code == 200
    body = response.json()
    assert body["problems"] == 1
    assert body["findings"][0]["rule"] == "R1"
    assert body["scores"]["NIST"]["score"] == 73.1


def test_oversized_file_is_refused():
    client = TestClient(routes.app)
    data = b"a" * (check.MAX_BYTES + 1)
    response = client.post("/api/check", files={"file": ("big.yml", data, "text/yaml")})
    assert response.status_code == 413


def test_unreadable_file_gives_clear_error():
    client = TestClient(routes.app)
    response = client.post("/api/check", files={"file": ("bad.yml", b"jobs: [unclosed", "text/yaml")})
    assert response.status_code == 400
    assert "could not be read" in response.json()["detail"]
    

def test_upload_page_is_served_with_a_file_input():
    client = TestClient(routes.app)
    response = client.get("/check")
    assert response.status_code == 200
    assert 'id="file"' in response.text