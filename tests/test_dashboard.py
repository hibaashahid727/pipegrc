from fastapi.testclient import TestClient

from app.api.routes import DASHBOARD_PAGE, app

client = TestClient(app)


def test_dashboard_page_is_served_at_the_root():
    response = client.get("/")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert "PipeGRC Dashboard" in response.text


def test_dashboard_uses_every_endpoint_it_needs():
    page = DASHBOARD_PAGE.read_text(encoding="utf-8")
    for endpoint in ["/api/scan", "/api/history", "/api/scans/", "/api/waivers", "/api/export/"]:
        assert endpoint in page


def test_dashboard_never_inserts_raw_html():
    # Workflow text is written by other people. The page must show it as text only.
    page = DASHBOARD_PAGE.read_text(encoding="utf-8")
    assert "innerHTML" not in page
    assert "insertAdjacentHTML" not in page