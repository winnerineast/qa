"""Offline tests for v0.6 W5 GitHub Actions and GitLab CI template generation."""

from __future__ import annotations

from pathlib import Path

import pytest

from testagent import cli
from testagent.feedback import (
    render_github_actions_workflow,
    render_gitlab_ci_config,
    write_ci_template,
)


def test_render_github_and_gitlab_ci_templates() -> None:
    gh = render_github_actions_workflow("my_app", probes="test_suite,ui_smoke", fail_on="critical")
    assert "python -m testagent.cli run --target my_app --diff-only --probes test_suite,ui_smoke --sarif report.sarif --fail-on critical" in gh
    assert "github/codeql-action/upload-sarif@v3" in gh
    assert "python -m testagent.cli ui map --target my_app --mermaid" in gh
    assert "GITHUB_STEP_SUMMARY" in gh

    gl = render_gitlab_ci_config("my_app", probes="static_lint,ui_smoke", fail_on="medium")
    assert "python -m testagent.cli run --target my_app --diff-only --probes static_lint,ui_smoke --sarif gl-sast-report.sarif --fail-on medium" in gl
    assert "sast: gl-sast-report.sarif" in gl
    assert "ui map --target my_app --mermaid" in gl


def test_write_ci_template_overwrite_guard_and_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    gh_out = tmp_path / ".github" / "workflows" / "testagent.yml"
    rc1 = cli.main(["ci", "init", "--provider", "github", "--target", "demo_proj", "--output", str(gh_out)])
    assert rc1 == 0
    assert gh_out.is_file()
    assert "demo_proj" in capsys.readouterr().out

    # Overwrite guard must refuse silent replacement.
    with pytest.raises(FileExistsError):
        write_ci_template("github", "demo_proj", gh_out, overwrite=False)

    rc_conflict = cli.main(["ci", "init", "--provider", "github", "--target", "demo_proj", "--output", str(gh_out)])
    assert rc_conflict == 1
    capsys.readouterr()

    rc_overwrite = cli.main(
        [
            "ci",
            "init",
            "--provider",
            "github",
            "--target",
            "demo_proj",
            "--output",
            str(gh_out),
            "--fail-on",
            "low",
            "--overwrite",
        ]
    )
    assert rc_overwrite == 0
    assert "--fail-on low" in gh_out.read_text(encoding="utf-8")

    gl_out = tmp_path / ".gitlab-ci.yml"
    rc_gl = cli.main(["ci", "init", "--provider", "gitlab", "--target", "demo_proj", "--output", str(gl_out)])
    assert rc_gl == 0
    assert "gl-sast-report.sarif" in gl_out.read_text(encoding="utf-8")


def test_external_repo_ci_template_and_playwright_cache(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    ext_gh = tmp_path / "ext_gh.yml"
    rc = cli.main(
        [
            "ci",
            "init",
            "--provider",
            "github",
            "--target",
            "app_proj",
            "--testagent-repo",
            "acme/TestAgent",
            "--output",
            str(ext_gh),
        ]
    )
    capsys.readouterr()
    assert rc == 0
    txt = ext_gh.read_text(encoding="utf-8")
    assert "repository: acme/TestAgent" in txt
    assert "path: _testagent" in txt
    assert "PYTHONPATH: _testagent" in txt
    assert "requirements-ui.txt" in txt
    assert "playwright install chromium" in txt
    assert "actions/cache@v4" in txt

    ext_gl = render_gitlab_ci_config("app_proj", testagent_repo="https://git.example/TestAgent.git")
    assert "git clone --depth 1 https://git.example/TestAgent.git _testagent" in ext_gl
    assert "requirements-ui.txt" in ext_gl
    assert ".cache/testagent" in ext_gl
