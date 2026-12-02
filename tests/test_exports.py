import json
from pathlib import Path

from app.pipeline import finding_key, scan_file
from app.reporting.exporter import export_all, to_json, to_sarif

FIXTURES = Path(__file__).parent / "fixtures"
FRAMEWORKS = {"NIST", "ISO", "PISF", "COBIT"}

CLEAN_WORKFLOW = """\
name: r1-pinned-action
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567
"""


def test_tc15_json_has_findings_all_frameworks_and_timestamp():
    data = to_json(scan_file(FIXTURES / "r1_unpinned.yml", "demo"))
    assert data["generated_at"]
    assert data["findings"][0]["rule"] == "R1"
    assert set(data["scores"]) == FRAMEWORKS
    assert set(data["findings"][0]["controls"]) == FRAMEWORKS


def test_tc15_sarif_has_version_results_mappings_and_timestamp():
    sarif = to_sarif(scan_file(FIXTURES / "r1_unpinned.yml", "demo"))
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["invocations"][0]["endTimeUtc"]
    result = run["results"][0]
    assert result["ruleId"] == "R1"
    assert result["level"] == "error"
    assert set(result["properties"]["controls"]) == FRAMEWORKS


def test_accepted_risk_is_marked_suppressed_in_sarif():
    first = scan_file(FIXTURES / "r1_unpinned.yml", "demo")
    key = finding_key(first["findings"][0])
    waived = scan_file(FIXTURES / "r1_unpinned.yml", "demo", waived={key})
    result = to_sarif(waived)["runs"][0]["results"][0]
    assert "suppressions" in result


def test_tc15_pdf_and_files_are_written_for_a_problem_scan(tmp_path):
    paths = export_all(FIXTURES / "r1_unpinned.yml", tmp_path, "demo")
    assert set(json.loads(paths["json"].read_text(encoding="utf-8"))["scores"]) == FRAMEWORKS
    assert "runs" in json.loads(paths["sarif"].read_text(encoding="utf-8"))
    pdf = paths["pdf"].read_bytes()
    assert pdf.startswith(b"%PDF")
    assert b"%%EOF" in pdf[-1024:]


def test_pdf_is_written_for_a_clean_scan(tmp_path):
    workflow = tmp_path / "clean.yml"
    workflow.write_text(CLEAN_WORKFLOW, encoding="utf-8")
    paths = export_all(workflow, tmp_path, "demo")
    assert json.loads(paths["json"].read_text(encoding="utf-8"))["findings"] == []
    assert paths["pdf"].read_bytes().startswith(b"%PDF")