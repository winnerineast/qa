"""Tests for ExecSandbox target isolation, checkout, cleanup, env scrubbing, and masking."""

from __future__ import annotations

from pathlib import Path
import subprocess
import sys

import pytest

from testagent.contracts import CommandsConfig, EnvConfig, TargetProfile
from testagent.sandbox import ExecSandbox, gc_sandboxes, run


def _git_snapshot(repo: Path) -> tuple[str, str, list[tuple[str, float]]]:
    st = subprocess.run(
        ["git", "--no-optional-locks", "-C", str(repo), "status", "--porcelain"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    co = subprocess.run(["git", "-C", str(repo), "count-objects", "-v"], capture_output=True, text=True, check=True).stdout
    git_dir = repo / ".git"
    listing = sorted(
        (str(p.relative_to(git_dir)).replace("\\", "/"), p.stat().st_mtime)
        for p in git_dir.rglob("*")
        if p.is_file()
    )
    return st, co, listing


def _make_two_commit_repo(repo: Path) -> tuple[str, str]:
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True, capture_output=True)
    (repo / "a.txt").write_text("v1\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "c1"], cwd=repo, check=True, capture_output=True)
    sha1 = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()

    (repo / "a.txt").write_text("v2\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "c2"], cwd=repo, check=True, capture_output=True)
    sha2 = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    return sha1, sha2


def test_exec_sandbox_isolation_checkout_cleanup_and_gc(tmp_path: Path) -> None:
    repo = tmp_path / "target_repo"
    sha1, _sha2 = _make_two_commit_repo(repo)
    prof = TargetProfile(
        name="demo",
        repo=str(repo),
        commands=CommandsConfig(full_suite=["pytest"], targeted=["pytest"]),
    )

    before = _git_snapshot(repo)
    sb_path: Path | None = None
    with ExecSandbox(prof, sha1) as sb:
        sb_path = sb
        assert sb.exists()
        assert (sb / "a.txt").read_text(encoding="utf-8") == "v1\n"
        checked_sha = subprocess.run(["git", "-C", str(sb), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
        assert checked_sha == sha1

    assert sb_path is not None and not sb_path.exists()
    after = _git_snapshot(repo)
    assert after == before

    # keep=True persists until gc_sandboxes() removes it
    with ExecSandbox(prof, sha1, keep=True) as kept:
        kept_dir = kept
    assert kept_dir.exists()
    assert gc_sandboxes() >= 1
    assert not kept_dir.exists()


def test_runner_cwd_guard_env_unset_and_secret_masking(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "target_repo"
    sha1, _ = _make_two_commit_repo(repo)
    prof = TargetProfile(
        name="demo",
        repo=str(repo),
        commands=CommandsConfig(full_suite=["pytest"], targeted=["pytest"]),
        env=EnvConfig(unset=["PKG_RUN_LIVE", "TEST_UNSET_VAR"]),
    )
    monkeypatch.setenv("TEST_UNSET_VAR", "must_be_scrubbed")

    # Rejects cwd == repo and cwd inside repo
    with pytest.raises(ValueError, match="Refusing to run"):
        run([sys.executable, "-c", "print(1)"], cwd=repo, profile=prof)
    sub = repo / "sub"
    sub.mkdir()
    with pytest.raises(ValueError, match="Refusing to run"):
        run([sys.executable, "-c", "print(1)"], cwd=sub, profile=prof)

    with ExecSandbox(prof, sha1) as sb:
        res = run(
            [
                sys.executable,
                "-c",
                'import os; print("ENV=" + os.environ.get("TEST_UNSET_VAR", "MISSING")); print("sk-TESTCANARY0123456789abcdef")',
            ],
            cwd=sb,
            profile=prof,
        )
        assert res.exit_code == 0
        assert "ENV=MISSING" in res.stdout_tail
        assert "must_be_scrubbed" not in res.stdout_tail
        assert "sk-TESTCANARY0123456789abcdef" not in res.stdout_tail
        assert "[SECRET]" in res.stdout_tail


def test_rmtree_safe_retries_transient_winerror_32(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import shutil
    from testagent.sandbox.workspace import rmtree_safe

    target = tmp_path / "locked_sb"
    target.mkdir()
    (target / "f.txt").write_text("hi", encoding="utf-8")

    orig_rmtree = shutil.rmtree
    attempts = {"n": 0}

    def _flaky_rmtree(p: Path, onexc=None) -> None:
        attempts["n"] += 1
        if attempts["n"] <= 2:
            err = PermissionError("sharing violation")
            err.winerror = 32  # type: ignore[attr-defined]
            raise err
        orig_rmtree(p, onexc=onexc)

    monkeypatch.setattr(shutil, "rmtree", _flaky_rmtree)
    rmtree_safe(target, retries=5, base_delay_s=0.002)
    assert attempts["n"] == 3
    assert not target.exists()

    # Non-transient errors must re-raise immediately without retrying.
    target2 = tmp_path / "perm_denied"
    target2.mkdir()
    calls_perm = {"n": 0}

    def _hard_fail(p: Path, onexc=None) -> None:
        calls_perm["n"] += 1
        err = PermissionError("hard failure")
        err.winerror = 999  # type: ignore[attr-defined]
        raise err

    monkeypatch.setattr(shutil, "rmtree", _hard_fail)
    with pytest.raises(PermissionError, match="hard failure"):
        rmtree_safe(target2, retries=5, base_delay_s=0.002)
    assert calls_perm["n"] == 1


def test_rmtree_safe_retries_winerror_145_and_caps_backoff(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import shutil
    import time

    from testagent.sandbox.workspace import rmtree_safe

    target = tmp_path / "dir_not_empty_sb"
    target.mkdir()
    (target / "f.txt").write_text("hi", encoding="utf-8")

    orig_rmtree = shutil.rmtree
    attempts = {"n": 0}
    sleeps: list[float] = []

    def _flaky_145(p: Path, onexc=None) -> None:
        attempts["n"] += 1
        if attempts["n"] <= 3:
            err = OSError("directory not empty")
            err.winerror = 145  # type: ignore[attr-defined]
            raise err
        orig_rmtree(p, onexc=onexc)

    monkeypatch.setattr(shutil, "rmtree", _flaky_145)
    monkeypatch.setattr(time, "sleep", lambda s: sleeps.append(s))
    rmtree_safe(target, retries=6, base_delay_s=0.05, max_delay_s=0.12)
    assert attempts["n"] == 4
    assert sleeps == [0.05, 0.1, 0.12]
    assert not target.exists()


def test_rmtree_safe_default_budget_outlasts_a_busy_windows_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A lock that clears after many retries (antivirus or indexer on a busy machine) must not fail cleanup."""
    import shutil
    import time

    from testagent.sandbox.workspace import rmtree_safe

    target = tmp_path / "busy_sb"
    target.mkdir()
    (target / "f.txt").write_text("hi", encoding="utf-8")

    orig_rmtree = shutil.rmtree
    attempts = {"n": 0}
    sleeps: list[float] = []
    transient_failures = 12  # more than the old default of 10 attempts

    def _busy(p: Path, onexc=None) -> None:
        attempts["n"] += 1
        if attempts["n"] <= transient_failures:
            err = PermissionError("file in use by another process")
            err.winerror = 32  # type: ignore[attr-defined]
            raise err
        orig_rmtree(p, onexc=onexc)

    monkeypatch.setattr(shutil, "rmtree", _busy)
    monkeypatch.setattr(time, "sleep", lambda s: sleeps.append(s))
    rmtree_safe(target)  # default arguments only
    assert attempts["n"] == transient_failures + 1
    assert not target.exists()
    assert sum(sleeps) < 60.0, "the default budget must stay bounded"
