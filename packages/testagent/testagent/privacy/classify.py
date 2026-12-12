"""File category and language classification for privacy matrix evaluation."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import PurePosixPath

from testagent.contracts import TargetProfile
from testagent.languages import detect_code_language

_PROSE_EXTS = frozenset({".md", ".markdown", ".txt", ".rst"})


@dataclass(frozen=True)
class FileClassification:
    """Result of classifying a target repository relative path."""

    relpath: str
    category: str  # "secret_file" | "client_data" | "public_oss" | "code_logic"
    language: str  # "python" | "javascript" | "typescript" | "go" | "rust" | "java" | "markdown" | "text"
    has_code_identifiers: bool


def normalize_relpath(relpath: str) -> str:
    """Normalize a repository-relative path to POSIX forward slashes."""
    return relpath.replace("\\", "/").lstrip("./")


def match_glob(relpath: str, pattern: str) -> bool:
    """Match a POSIX relative path against a glob supporting `**` at any depth."""
    norm = normalize_relpath(relpath)
    pat = normalize_relpath(pattern)
    p = PurePosixPath(norm)
    if p.full_match(pat):
        return True
    # Also support `dir/**` matching files directly inside `dir/` or nested.
    if pat.endswith("/**"):
        prefix = pat[:-3]
        if norm == prefix or norm.startswith(prefix + "/"):
            return True
    return False


def detect_language(relpath: str) -> tuple[str, bool]:
    """Return `(language, has_code_identifiers)` for a relative file path."""
    norm = normalize_relpath(relpath)
    code_lang = detect_code_language(norm)
    if code_lang is not None:
        return code_lang, True
    suffix = PurePosixPath(norm).suffix.lower()
    if suffix in _PROSE_EXTS:
        return "markdown", False
    return "text", True


def classify_file(relpath: str, profile: TargetProfile) -> FileClassification:
    """Classify a file by profile globs (fail-closed precedence) and language."""
    norm = normalize_relpath(relpath)
    lang, has_ids = detect_language(norm)

    for pat in profile.files.secret_file:
        if match_glob(norm, pat):
            return FileClassification(relpath=norm, category="secret_file", language=lang, has_code_identifiers=has_ids)
    for pat in profile.files.client_data:
        if match_glob(norm, pat):
            return FileClassification(relpath=norm, category="client_data", language=lang, has_code_identifiers=has_ids)
    for pat in profile.files.public_oss:
        if match_glob(norm, pat):
            return FileClassification(relpath=norm, category="public_oss", language=lang, has_code_identifiers=has_ids)
    return FileClassification(relpath=norm, category="code_logic", language=lang, has_code_identifiers=has_ids)
