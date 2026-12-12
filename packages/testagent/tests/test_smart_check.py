"""Offline tests for v0.8 Y3 one-click adaptive `testagent check` layer."""

from __future__ import annotations

from pathlib import Path
import subprocess

import pytest

from testagent import cli
from testagent.paths import get_target_dir


def _init_two_commit_repo(repo: Path, files: dict[str, str], files2: dict[str, str]) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    for rel, txt in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(txt, encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "c1"], check=True, capture_output=True)

    for rel, txt in files2.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(txt, encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "c2"], check=True, capture_output=True)


def test_smart_check_dry_run_and_zero_config_quick_execution(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "smart_py"
    _init_two_commit_repo(
        repo,
        {"pyproject.toml": "[project]\nname='smart'\n", "mod.py": "def ok():\n    return 1\n"},
        {"mod.py": "import os\ndef f():\n    return undef_var\n"},
    )

    # 1. Dry-run auto-initializes outside target repo and chooses non-UI quick plan.
    rc_dry = cli.main(["check", str(repo), "--mode", "quick", "--dry-run"])
    dry_out = capsys.readouterr().out
    assert rc_dry == 0
    assert "auto_initialized=True" in dry_out
    assert "diff_only=True" in dry_out
    assert "ui_smoke" not in dry_out
    assert (get_target_dir("smart_py") / "profile.toml").is_file()
    assert subprocess.run(
        ["git", "-C", str(repo), "status", "--porcelain"], capture_output=True, text=True, check=True
    ).stdout == ""

    # 2. Real quick execution finds undef_var (F821 -> high), generates HTML & SARIF, exits 1 on --fail-on high.
    rc_run = cli.main(["check", str(repo), "--mode", "quick", "--fail-on", "high"])
    run_out = capsys.readouterr().out
    assert rc_run == 1
    assert "Top Findings:" in run_out
    assert "report.html" in run_out
    assert "report.sarif" in run_out
    assert "triage --target smart_py --fingerprint" in run_out
    assert "ci init --provider github --target smart_py" in run_out

    # Extract fingerprint printed in summary and verify triage clears the gate.
    fp_line = next(ln for ln in run_out.splitlines() if "[fp=" in ln)
    fp = fp_line.split("[fp=", 1)[1].split("]", 1)[0]
    assert cli.main(["triage", "--target", "smart_py", "--fingerprint", fp, "--lifecycle", "wont_fix"]) == 0
    capsys.readouterr()

    rc_after = cli.main(["check", str(repo), "--mode", "quick", "--fail-on", "high"])
    capsys.readouterr()
    assert rc_after == 0
