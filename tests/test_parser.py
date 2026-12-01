from pathlib import Path

from app.detection.parser import parse_workflow

FIXTURES = Path(__file__).parent / "fixtures"


def test_parses_unpinned_workflow():
    wf = parse_workflow(FIXTURES / "r1_unpinned.yml")
    assert wf["name"] == "r1-unpinned-action"
    assert wf["on"] == "push"
    assert "build" in wf["jobs"]
    