from app.validation_run import read_repos


def test_read_repos_skips_blank_lines_and_comments(tmp_path):
    repos = tmp_path / "repos.txt"
    repos.write_text("# comment\n\nhttps://github.com/a/b\n  https://github.com/c/d  \n", encoding="utf-8")
    assert read_repos(repos) == ["https://github.com/a/b", "https://github.com/c/d"]