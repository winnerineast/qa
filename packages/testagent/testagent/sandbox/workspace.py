"""Isolated local-clone execution sandboxes (never writes into target repo)."""

from __future__ import annotations

import gc
import os
import shutil
import stat
import subprocess
import time
import uuid
from pathlib import Path
from typing import Any

from testagent.contracts import TargetProfile
from testagent.paths import get_testagent_home

_TRANSIENT_WINERRORS: frozenset[int] = frozenset({5, 32, 145})


def _handle_remove_readonly(func: Any, path: str, exc: BaseException) -> None:
    os.chmod(path, stat.S_IWRITE)
    func(path)


def rmtree_safe(
    path: Path,
    *,
    retries: int = 20,
    base_delay_s: float = 0.05,
    max_delay_s: float = 2.0,
) -> None:
    """Remove a directory tree including read-only git objects, with exponential backoff on Windows locks.

    The default budget is about 30 seconds in total. Antivirus or search indexing can hold
    a sandbox directory for longer than a few seconds on a busy machine. A lock that outlives
    the budget still raises the last OSError; it is never swallowed.
    """
    if not path.exists():
        return
    attempts = max(1, int(retries))
    for attempt in range(attempts):
        try:
            shutil.rmtree(path, onexc=_handle_remove_readonly)
            return
        except OSError as exc:
            winerr = getattr(exc, "winerror", None)
            if winerr not in _TRANSIENT_WINERRORS or attempt == attempts - 1:
                raise
            gc.collect()
            delay_s = min(base_delay_s * (2**attempt), max_delay_s)
            time.sleep(delay_s)


def clone_local(repo: Path, dst: Path) -> None:
    """Create a `--local --no-checkout` clone outside `repo` without touching `repo`."""
    repo_res = repo.resolve()
    dst_res = dst.resolve()
    if dst_res == repo_res or repo_res in dst_res.parents:
        raise ValueError(f"Sandbox destination '{dst_res}' must not be inside target repo '{repo_res}'")
    dst_res.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["git", "clone", "--local", "--no-checkout", str(repo_res), str(dst_res)],
        cwd=str(dst_res.parent),
        check=True,
        capture_output=True,
        text=True,
    )


class ExecSandbox:
    """Context-managed detached-HEAD execution sandbox under TESTAGENT_HOME/sb/."""

    def __init__(self, profile: TargetProfile, sha: str, *, keep: bool = False) -> None:
        self.profile = profile
        self.sha = sha
        self.keep = keep
        self.dir = get_testagent_home() / "sb" / uuid.uuid4().hex[:8]

    def __enter__(self) -> Path:
        clone_local(Path(self.profile.repo), self.dir)
        subprocess.run(
            ["git", "-C", str(self.dir), "checkout", "--detach", "-q", self.sha],
            cwd=str(self.dir.parent),
            check=True,
            capture_output=True,
            text=True,
        )
        return self.dir

    def __exit__(self, *args: Any) -> None:
        if not self.keep:
            rmtree_safe(self.dir)


def restore_sandbox(exec_dir: Path, target_sha: str) -> None:
    """Reset a throwaway ExecSandbox git checkout to `target_sha` and remove untracked files."""
    subprocess.run(
        ["git", "-C", str(exec_dir), "checkout", "--force", target_sha],
        cwd=str(exec_dir.parent),
        capture_output=True,
        check=False,
    )
    subprocess.run(
        ["git", "-C", str(exec_dir), "clean", "-fd"],
        cwd=str(exec_dir.parent),
        capture_output=True,
        check=False,
    )


def gc_sandboxes() -> int:
    """Remove all sandbox (`sb/`) and model workspace (`mw/`) dirs under TESTAGENT_HOME."""
    home = get_testagent_home()
    removed = 0
    for sub in ("sb", "mw"):
        root = home / sub
        if not root.exists():
            continue
        for child in list(root.iterdir()):
            if child.is_dir():
                rmtree_safe(child)
                removed += 1
            elif child.exists():
                child.unlink()
                removed += 1
    return removed
