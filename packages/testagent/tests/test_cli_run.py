"""End-to-end tests for CLI `run`, `gc`, report generation, and sandbox cleanup."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

from testagent.cli import main
from testagent.paths import get_testagent_home
from testagent.store import FindingsStore


def test_cli_run_and_gc_end_to_end(tmp_path: Path) -> None:
    repo = tmp_path / "app_repo"
    (repo / "pkg").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)
    (repo / "pyproject.toml").write_text('[tool.ruff.lint]\nselect = ["F"]\n', encoding="utf-8")
    (repo / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "pkg" / "mod.py").write_text("import sys\n\ndef ok():\n    return 1\n", encoding="utf-8")
    (repo / "tests" / "test_app.py").write_text("def test_fail():\n    assert False\n", encoding="utf-8")

    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

    prof_path = tmp_path / "demo_profile.toml"
    exe = sys.executable.replace("\\", "/")
    repo_posix = str(repo).replace("\\", "/")
    prof_path.write_text(
        f'name = "demo_cli"\n'
        f'repo = "{repo_posix}"\n'
        f'[commands]\n'
        f'full_suite = ["{exe}", "-m", "pytest", "-q", "-p", "no:cacheprovider"]\n'
        f'targeted = ["{exe}", "-m", "pytest", "-q", "-p", "no:cacheprovider"]\n'
        f'guardrails = ["{exe}", "-c", "print(\'ok\')"]\n',
        encoding="utf-8",
    )

    rc = main(["run", "--target", str(prof_path), "--probes", "test_suite,static_lint,guardrails"])
    assert rc == 0

    runs_dir = get_testagent_home() / "demo_cli" / "runs"
    run_dirs = list(runs_dir.iterdir())
    assert len(run_dirs) == 1
    md_file = run_dirs[0] / "report.md"
    json_file = run_dirs[0] / "report.json"
    assert md_file.exists() and json_file.exists()

    md_text = md_file.read_text(encoding="utf-8")
    assert "No model egress." in md_text
    assert "F401" in md_text
    assert "test_fail" in md_text

    data = json.loads(json_file.read_text(encoding="utf-8"))
    assert data["findings_count"] >= 2
    assert data["egress_ledger"] == []

    with FindingsStore("demo_cli") as store:
        rows = store._conn.execute("SELECT COUNT(*) FROM findings").fetchone()
        assert rows is not None and int(rows[0]) >= 2

    # Sandbox directory was cleaned up automatically.
    sb_root = get_testagent_home() / "sb"
    assert not sb_root.exists() or list(sb_root.iterdir()) == []

    # Exercise `review` CLI with a redaction_terms_ref file path (regression test for load_wordlist ref signature).
    wl_file = tmp_path / "terms.txt"
    wl_file.write_text("# comment\nAcmeProject\n", encoding="utf-8")
    wl_posix = str(wl_file).replace("\\", "/")
    prof_wl = tmp_path / "demo_review_profile.toml"
    prof_wl.write_text(
        f'name = "demo_cli"\n'
        f'repo = "{repo_posix}"\n'
        f'redaction_terms_ref = "file:{wl_posix}"\n'
        f'[commands]\n'
        f'full_suite = ["{exe}", "-m", "pytest", "-q", "-p", "no:cacheprovider"]\n'
        f'targeted = ["{exe}", "-m", "pytest", "-q", "-p", "no:cacheprovider"]\n'
        f'guardrails = ["{exe}", "-c", "print(\'ok\')"]\n',
        encoding="utf-8",
    )
    assert main(["review", "--target", str(prof_wl), "--probes", "static_lint"]) == 0
    assert main(["review", "--target", str(prof_wl), "--probes", "static_lint", "--min-tier", "T3_PUBLIC", "--max-tier", "T0_LOCAL"]) == 2
    assert main(["gc"]) == 0
