from app import validation_run
from app.validation_run import FRAMEWORKS, read_repos, scan_one


def test_read_repos_skips_blank_lines_and_comments(tmp_path):
    repos = tmp_path / "repos.txt"
    repos.write_text("# comment\n\nhttps://github.com/a/b\n  https://github.com/c/d  \n", encoding="utf-8")
    assert read_repos(repos) == ["https://github.com/a/b", "https://github.com/c/d"]


def test_scan_one_counts_findings_per_rule_and_failed_controls(monkeypatch):
    controls = {"A": "FAIL", "B": "PASS", "C": "NOT ASSESSABLE"}
    fake_result = [
        {
            "file": "ci.yml",
            "findings": [{"rule": "R1"}, {"rule": "R1"}, {"rule": "R7"}],
            "scores": {fw: {"score": 50.0, "controls": controls} for fw in FRAMEWORKS},
        }
    ]
    monkeypatch.setattr(validation_run, "scan_repository", lambda url, conn: fake_result)

    row = scan_one("https://github.com/a/b", None)
    assert row["problems"] == 3
    assert row["R1_findings"] == 2
    assert row["R7_findings"] == 1
    assert row["R2_findings"] == 0
    assert row["NIST_failed_controls"] == 1
    assert row["NIST_average_score"] == 50.0