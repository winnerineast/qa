"""Tests for Phase 7 guardrail-validated BriefPatch generator."""

from __future__ import annotations

from pathlib import Path
import subprocess
import sys

import pytest

from testagent.contracts import CommandsConfig, ConventionsConfig, Evidence, Finding, Repro, TargetProfile
from testagent.feedback import BriefGuardrailError, generate_brief_patch, next_brief_id
from testagent.sandbox import ExecSandbox


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout.strip()


def _init_oa_like_repo(tmp_path: Path, *, guardrail_rc: int = 0) -> tuple[Path, str, TargetProfile]:
    repo = tmp_path / "oa_repo"
    (repo / "docs" / "tasks").mkdir(parents=True)
    (repo / "pkg").mkdir(parents=True)
    (repo / "pkg" / "ingest.py").write_text("def load():\n    return 1\n", encoding="utf-8")
    (repo / "docs" / "tasks" / "ACT-146.md").write_text("# ACT-146\n", encoding="utf-8")
    (repo / "action_tracking.md").write_text(
        "\n".join(
            [
                "| # | Task | Priority | Milestone Gate | Who | Status |",
                "|---|---|---|---|---|---|",
                "| ACT-147 | **Standalone MCP (`docs/tasks/ACT-147.md`)**: done | High | WP | Dev | **Unverified** |",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    _git(repo, "init")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "config", "user.email", "t@example.com")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")
    sha = _git(repo, "rev-parse", "HEAD")

    prof = TargetProfile(
        name="oa_like",
        repo=str(repo),
        convention="ontologyagent",
        commands=CommandsConfig(
            full_suite=[sys.executable, "-m", "pytest", "-q"],
            targeted=[sys.executable, "-m", "pytest", "-q"],
            guardrails=[sys.executable, "-c", f"import sys; sys.exit({guardrail_rc})"],
        ),
        conventions=ConventionsConfig(forbidden_words=["sovereign", "air-gapped"]),
    )
    return repo, sha, prof


def _sample_finding(sha: str, *, title: str = "Undefined SUPPORTED_EXTS", status: str = "proven") -> Finding:
    return Finding(
        fingerprint="f_act148",
        probe="static_lint",
        category="bug",
        severity="high",
        title=title,
        path="pkg/ingest.py",
        line_start=2,
        line_end=2,
        rule_id="F821",
        evidence=[Evidence(kind="code_location", detail="pkg/ingest.py:2 F821")],
        repro=Repro(command=["pytest", "-q", "tests/test_repro.py"]),
        status=status,  # type: ignore[arg-type]
        sources=["static_lint"],
        target_sha=sha,
    )


def test_brief_patch_generation_and_clean_apply(tmp_path: Path) -> None:
    repo, sha, prof = _init_oa_like_repo(tmp_path, guardrail_rc=0)
    out_dir = tmp_path / "run_out"

    with ExecSandbox(prof, sha) as sb:
        assert next_brief_id(sb, prof) == "ACT-148"
        res = generate_brief_patch(
            [_sample_finding(sha), _sample_finding(sha, title="Ignored guess", status="unconfirmed")],
            profile=prof,
            exec_dir=sb,
            output_dir=out_dir,
            run_id="run_bp",
            target_sha=sha,
        )
        assert res is not None
        assert res.brief_id == "ACT-148"
        assert res.findings_included == 1
        assert res.guardrails_passed is True
        assert _git(sb, "status", "--porcelain") == ""

        patch_file = Path(res.patch_path)
        assert patch_file.is_file()
        patch_text = patch_file.read_text(encoding="utf-8")
        assert "docs/tasks/ACT-148.md" in patch_text
        assert "action_tracking.md" in patch_text
        assert "**Open**" in patch_text
        assert "**Verified**" not in patch_text

        subprocess.run(["git", "-C", str(sb), "apply", "--check", str(patch_file)], check=True, capture_output=True)

    assert _git(repo, "status", "--porcelain") == ""


def test_brief_patch_blocks_forbidden_words_and_guardrail_failures(tmp_path: Path) -> None:
    _repo, sha, prof_ok = _init_oa_like_repo(tmp_path / "c1", guardrail_rc=0)
    out_dir = tmp_path / "out_fail"
    with ExecSandbox(prof_ok, sha) as sb:
        with pytest.raises(BriefGuardrailError, match="forbidden word"):
            generate_brief_patch(
                [_sample_finding(sha, title="Add sovereign cloud check")],
                profile=prof_ok,
                exec_dir=sb,
                output_dir=out_dir,
                run_id="run_forb",
                target_sha=sha,
            )
    assert not out_dir.exists()

    _repo2, sha2, prof_bad = _init_oa_like_repo(tmp_path / "c2", guardrail_rc=2)
    with ExecSandbox(prof_bad, sha2) as sb2:
        with pytest.raises(BriefGuardrailError, match="guardrails failed"):
            generate_brief_patch(
                [_sample_finding(sha2)],
                profile=prof_bad,
                exec_dir=sb2,
                output_dir=out_dir,
                run_id="run_gr",
                target_sha=sha2,
            )
        assert _git(sb2, "status", "--porcelain") == ""
    assert not out_dir.exists()
