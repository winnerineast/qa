"""Read-only git access to target repositories (never writes to target)."""

from __future__ import annotations

from pathlib import Path
import subprocess
from typing import Any

from testagent.contracts import TargetProfile
from testagent.privacy.classify import detect_language, match_glob, normalize_relpath
from testagent.privacy.filters.js_treesitter import build_js_project_symbols
from testagent.privacy.filters.py_ast import build_python_project_symbols
from testagent.privacy.filters.treesitter_filter import build_treesitter_project_symbols

ALLOWED_GIT_SUBCOMMANDS: frozenset[str] = frozenset({"ls-files", "ls-tree", "cat-file", "rev-parse", "show", "log"})


def run_readonly_git(repo: Path, subcommand: str, args: list[str]) -> bytes:
    """Execute an allowlisted read-only git subcommand against `repo`."""
    if subcommand not in ALLOWED_GIT_SUBCOMMANDS:
        raise ValueError(f"Disallowed git subcommand against target repo: '{subcommand}'")
    proc = subprocess.run(
        ["git", "-C", str(repo), subcommand, *args],
        capture_output=True,
        check=True,
    )
    return proc.stdout


def resolve_ref(repo: Path, ref: str = "HEAD") -> str:
    """Resolve `ref` (branch, tag, or SHA) in `repo` to a full 40-char commit SHA."""
    return run_readonly_git(repo, "rev-parse", [f"{ref}^{{commit}}"]).decode("utf-8").strip()


def head_sha(repo: Path) -> str:
    """Return full HEAD commit SHA for `repo`."""
    return resolve_ref(repo, "HEAD")


def ls_files(repo: Path, *, rev: str | None = None) -> list[str]:
    """Return tracked relative paths at `rev` (via `ls-tree`) or index `HEAD` (via `ls-files`)."""
    if rev and rev != "HEAD":
        raw = run_readonly_git(repo, "ls-tree", ["-r", "-z", "--name-only", rev])
    else:
        raw = run_readonly_git(repo, "ls-files", ["-z"])
    parts = [p for p in raw.split(b"\x00") if p]
    return [normalize_relpath(p.decode("utf-8", errors="replace")) for p in parts]


class BatchGitReader:
    """Long-lived `git cat-file --batch` reader for fast read-only file reads at a commit."""

    def __init__(self, repo: Path, rev: str = "HEAD") -> None:
        self.repo = repo
        self.rev = rev
        self._proc: subprocess.Popen[bytes] | None = None

    def __enter__(self) -> "BatchGitReader":
        self._proc = subprocess.Popen(
            ["git", "-C", str(self.repo), "cat-file", "--batch"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        return self

    def __exit__(self, *args: Any) -> None:
        if self._proc is not None:
            if self._proc.stdin:
                self._proc.stdin.close()
            self._proc.wait(timeout=5)
            self._proc = None

    def read_bytes(self, relpath: str) -> bytes | None:
        """Read raw bytes of `rev:relpath`, returning None if missing."""
        if self._proc is None or self._proc.stdin is None or self._proc.stdout is None:
            raise RuntimeError("BatchGitReader must be used inside a `with` block")
        spec = f"{self.rev}:{normalize_relpath(relpath)}\n".encode("utf-8")
        self._proc.stdin.write(spec)
        self._proc.stdin.flush()
        header = self._proc.stdout.readline().decode("utf-8", errors="replace").strip()
        if not header or header.endswith(" missing"):
            return None
        parts = header.rsplit(" ", 2)
        if len(parts) != 3:
            raise RuntimeError(f"Unexpected git cat-file header: {header!r}")
        size = int(parts[2])
        data = self._proc.stdout.read(size)
        # Consume trailing newline emitted after object payload by `--batch`.
        self._proc.stdout.read(1)
        return data

    def read_text(self, relpath: str) -> str | None:
        """Read UTF-8 text of `rev:relpath`, returning None if missing or binary."""
        raw = self.read_bytes(relpath)
        if raw is None:
            return None
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return None


def build_project_symbols_from_repo(repo: Path, profile: TargetProfile, rev: str = "HEAD") -> set[str]:
    """Collect project symbols across supported code languages at `rev` (skipping public_oss)."""
    tracked = ls_files(repo, rev=rev)
    py_files: dict[str, str] = {}
    js_files: dict[str, str] = {}
    ts_files: list[tuple[str, str]] = []
    with BatchGitReader(repo, rev=rev) as reader:
        for rel in tracked:
            if any(match_glob(rel, pat) for pat in profile.files.public_oss):
                continue
            if any(match_glob(rel, pat) for pat in profile.files.secret_file):
                continue
            if any(match_glob(rel, pat) for pat in profile.files.client_data):
                continue
            lang, _ = detect_language(rel)
            if lang == "python":
                txt = reader.read_text(rel)
                if txt is not None:
                    py_files[rel] = txt
            elif lang == "javascript":
                txt = reader.read_text(rel)
                if txt is not None:
                    js_files[rel] = txt
            elif lang in ("typescript", "go", "rust", "java"):
                txt = reader.read_text(rel)
                if txt is not None:
                    ts_files.append((lang, txt))
    return (
        build_python_project_symbols(py_files)
        | build_js_project_symbols(js_files)
        | build_treesitter_project_symbols(ts_files)
    )
