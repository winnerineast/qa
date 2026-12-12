"""Scrubbed subprocess runner with target-cwd guard, tree kill, and secret masking."""

from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

from testagent.contracts import TargetProfile
from testagent.privacy.filters.base import FilterContext
from testagent.privacy.filters.secret import SecretFilter

_TAIL_BYTES = 65536


@dataclass(frozen=True)
class RunResult:
    """Masked tail output and timing from a sandboxed command."""

    exit_code: int
    stdout_tail: str
    stderr_tail: str
    duration_s: float
    timed_out: bool


def _mask_secrets(text: str) -> str:
    if not text:
        return text
    spans = SecretFilter().detect(text, "text", FilterContext())
    if not spans:
        return text
    spans.sort(key=lambda s: (s.start, -(s.end - s.start)))
    chosen = []
    last_end = -1
    for sp in spans:
        if sp.start < last_end or sp.end <= sp.start:
            continue
        chosen.append(sp)
        last_end = sp.end
    chunks: list[str] = []
    cursor = len(text)
    for sp in reversed(chosen):
        chunks.append(text[sp.end : cursor])
        chunks.append("[SECRET]")
        cursor = sp.start
    chunks.append(text[:cursor])
    return "".join(reversed(chunks))


def _decode_tail(raw: bytes | None, *, max_bytes: int = _TAIL_BYTES) -> str:
    if not raw:
        return ""
    sliced = raw[-max_bytes:] if max_bytes > 0 else raw
    return _mask_secrets(sliced.decode("utf-8", errors="replace"))


def _kill_process_tree(proc: subprocess.Popen[bytes]) -> None:
    if sys.platform == "win32":
        subprocess.run(
            ["taskkill", "/T", "/F", "/PID", str(proc.pid)],
            capture_output=True,
            check=False,
        )
    else:
        proc.kill()


def resolve_sandbox_python_executable(repo: Path) -> str | None:
    """Return read-only target `.venv` python executable if present, without writing to `repo`."""
    candidates = (
        [repo / ".venv" / "Scripts" / "python.exe", repo / "venv" / "Scripts" / "python.exe"]
        if sys.platform == "win32"
        else [repo / ".venv" / "bin" / "python", repo / "venv" / "bin" / "python"]
    )
    for cand in candidates:
        if cand.is_file():
            return str(cand)
    return None


def resolve_command_executable(cmd: Sequence[str], *, repo: Path | None = None) -> list[str]:
    """Resolve `cmd[0]` against active venv, read-only target venv, or PATH without mutating target."""
    if not cmd:
        return []
    head = str(cmd[0])
    if "/" in head or "\\" in head or Path(head).is_file():
        return list(cmd)

    if head in {"python", "python3"}:
        if repo is not None:
            venv_py = resolve_sandbox_python_executable(repo)
            if venv_py:
                return [venv_py, *cmd[1:]]
        return [sys.executable, *cmd[1:]]

    if head == "pytest":
        if repo is not None:
            venv_py = resolve_sandbox_python_executable(repo)
            if venv_py:
                return [venv_py, "-m", "pytest", *cmd[1:]]
        if importlib.util.find_spec("pytest") is not None:
            return [sys.executable, "-m", "pytest", *cmd[1:]]

    search_dirs: list[Path] = [
        Path(sys.executable).parent,
        Path(sys.executable).resolve().parent,
        Path(sys.executable).resolve().parent / "Scripts",
    ]
    if repo is not None:
        search_dirs.extend([repo / ".venv" / "Scripts", repo / ".venv" / "bin"])

    exts = ("", ".exe") if sys.platform == "win32" and not head.lower().endswith(".exe") else ("",)
    for d in search_dirs:
        if not d.is_dir():
            continue
        for ext in exts:
            cand = d / f"{head}{ext}"
            if cand.is_file():
                return [str(cand), *cmd[1:]]

    found = shutil.which(head)
    if found:
        return [found, *cmd[1:]]
    if head in {"ruff", "pytest", "mypy", "flake8"} and importlib.util.find_spec(head) is not None:
        return [sys.executable, "-m", head, *cmd[1:]]
    return list(cmd)


def run(
    cmd: list[str],
    *,
    cwd: Path,
    profile: TargetProfile,
    timeout_s: float = 600.0,
    extra_env: dict[str, str] | None = None,
    max_bytes: int = _TAIL_BYTES,
) -> RunResult:
    """Run `cmd` inside `cwd` (never inside `profile.repo`) with scrubbed env and masked output."""
    cwd_res = cwd.resolve()
    repo_res = Path(profile.repo).resolve()
    if cwd_res == repo_res or repo_res in cwd_res.parents:
        raise ValueError(f"Refusing to run command inside target repo '{repo_res}' (cwd='{cwd_res}')")

    env = os.environ.copy()
    for var in profile.env.unset:
        env.pop(var, None)
    if extra_env:
        env.update(extra_env)

    resolved_cmd = resolve_command_executable(cmd, repo=repo_res)
    t0 = time.perf_counter()
    proc = subprocess.Popen(
        resolved_cmd,
        cwd=str(cwd_res),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    timed_out = False
    try:
        out_b, err_b = proc.communicate(timeout=timeout_s)
        exit_code = int(proc.returncode if proc.returncode is not None else -1)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill_process_tree(proc)
        out_b, err_b = proc.communicate()
        exit_code = -1

    elapsed = time.perf_counter() - t0
    return RunResult(
        exit_code=exit_code,
        stdout_tail=_decode_tail(out_b, max_bytes=max_bytes),
        stderr_tail=_decode_tail(err_b, max_bytes=max_bytes),
        duration_s=round(elapsed, 3),
        timed_out=timed_out,
    )
