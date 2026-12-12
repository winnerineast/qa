"""OntologyAgent convention adapter (`action_tracking.md` and `docs/tasks/ACT-*.md`)."""

from __future__ import annotations

from pathlib import Path
import re

from testagent.contracts import TargetProfile
from testagent.privacy.classify import normalize_relpath
from testagent.repo_reader import BatchGitReader
from testagent.targets.base import TrackedClaim

_HEADER_COMMIT_RE = re.compile(r"^[0-9a-f]{7,40}$")
_BODY_COMMIT_RE = re.compile(r"^[0-9a-f]{7,10}$")
_BACKTICK_RE = re.compile(r"`([^`\r\n]+)`")
_RESTORED_PASSED_PARENS_RE = re.compile(r"restored\s+passed\s*\([^)]*\)", re.IGNORECASE)
_OA_SUMMARY_RE = re.compile(
    r"=== Parallel Probe Summary \((\d+) workers\):\s*(\d+) passed,\s*(\d+) failed"
)
_CODE_OR_DOC_EXTS: tuple[str, ...] = (
    ".py",
    ".js",
    ".ts",
    ".css",
    ".html",
    ".md",
    ".ps1",
    ".toml",
    ".json",
    ".sql",
    ".yaml",
    ".yml",
)


def _dedupe_preserve(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _split_markdown_row(line: str) -> list[str]:
    """Split a Markdown table row on unescaped `|` outside inline backtick code spans."""
    stripped = line.strip()
    if stripped.startswith("|"):
        stripped = stripped[1:]
    if stripped.endswith("|") and not stripped.endswith("\\|"):
        stripped = stripped[:-1]
    cells: list[str] = []
    buf: list[str] = []
    in_backticks = False
    i = 0
    while i < len(stripped):
        ch = stripped[i]
        if ch == "\\" and i + 1 < len(stripped) and stripped[i + 1] == "|":
            buf.append("|")
            i += 2
            continue
        if ch == "`":
            in_backticks = not in_backticks
            buf.append(ch)
        elif ch == "|" and not in_backticks:
            cells.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
        i += 1
    cells.append("".join(buf).strip())
    return cells


def _extract_bold_header_and_trailing_meta(task_cell: str) -> tuple[str, str, str]:
    """Return `(title, trailing_meta, body)` from an OA task cell."""
    m = re.match(r"^\*\*(.+?)\*\*\s*:?\s*(.*)$", task_cell.strip())
    if not m:
        return task_cell.strip(), task_cell.strip(), ""
    header = m.group(1).strip()
    body = m.group(2).strip()
    if not header.endswith(")"):
        return header, header, body

    depth = 0
    in_backticks = False
    open_idx = -1
    for i in range(len(header) - 1, -1, -1):
        ch = header[i]
        if ch == "`":
            in_backticks = not in_backticks
        elif not in_backticks:
            if ch == ")":
                depth += 1
            elif ch == "(":
                depth -= 1
                if depth == 0:
                    open_idx = i
                    break
    if open_idx == -1:
        return header, header, body
    title = header[:open_idx].strip()
    meta = header[open_idx + 1 : -1].strip()
    return title or header, meta, body


def _is_repo_path_token(tok: str) -> bool:
    """Return True if `tok` looks like a repo-relative file path (not a URL, route, or symbol)."""
    if not tok or tok.startswith("/") or "://" in tok:
        return False
    if any(ch in tok for ch in (" ", "\t", "*", "?", "<", ">", ";", "=", "{", "}", ":")):
        return False
    norm = normalize_relpath(tok)
    if norm.startswith("/") or ".." in Path(norm).parts:
        return False
    if "/" in norm:
        base = norm.rsplit("/", 1)[-1]
        return "." in base or base in {"AGENTS", "Makefile"}
    return norm.endswith(_CODE_OR_DOC_EXTS)


def _is_test_path(relpath: str) -> bool:
    norm = normalize_relpath(relpath)
    name = Path(norm).name
    return (norm.startswith("tests/") or "/tests/" in norm) and name.startswith("test_") and name.endswith(".py")


def parse_action_tracking_markdown(content: str, profile: TargetProfile) -> list[TrackedClaim]:
    """Parse tracked claims from `action_tracking.md` text."""
    id_re = re.compile(f"^{profile.conventions.id_pattern}$")
    brief_prefix = normalize_relpath(profile.conventions.briefs_dir).strip("/") + "/"
    claims: list[TrackedClaim] = []

    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line.startswith("|"):
            continue
        cells = _split_markdown_row(line)
        if len(cells) < 6:
            continue
        claim_id = cells[0].strip("*` ")
        if not id_re.match(claim_id):
            continue

        task_cell = cells[1]
        status_clean = cells[5].replace("*", "").replace("`", "").strip()
        title, meta, body = _extract_bold_header_and_trailing_meta(task_cell)

        commits: list[str] = []
        declared_files: list[str] = []
        declared_tests: list[str] = []
        brief_path: str | None = None

        for tok_match in _BACKTICK_RE.finditer(meta):
            tok = tok_match.group(1).strip()
            if _HEADER_COMMIT_RE.match(tok):
                commits.append(tok)
                continue
            if not _is_repo_path_token(tok):
                continue
            norm = normalize_relpath(tok)
            if norm.startswith(brief_prefix):
                if brief_path is None:
                    brief_path = norm
            elif _is_test_path(norm):
                declared_tests.append(norm)
            else:
                declared_files.append(norm)

        if not commits and body:
            cleaned_body = _RESTORED_PASSED_PARENS_RE.sub("", body)
            for tok_match in _BACKTICK_RE.finditer(cleaned_body):
                tok = tok_match.group(1).strip()
                if _BODY_COMMIT_RE.match(tok):
                    commits.append(tok)

        claims.append(
            TrackedClaim(
                claim_id=claim_id,
                title=title,
                status=status_clean,
                commits=_dedupe_preserve(commits),
                declared_files=_dedupe_preserve(declared_files),
                declared_tests=_dedupe_preserve(declared_tests),
                brief_path=brief_path,
                raw_row=raw_line,
            )
        )

    return claims


class OntologyAgentTargetAdapter:
    """Adapter for repositories following OntologyAgent's `action_tracking.md` convention."""

    def load_all_claims(
        self,
        repo: Path,
        profile: TargetProfile,
        *,
        rev: str = "HEAD",
    ) -> list[TrackedClaim]:
        tracker_rel = normalize_relpath(profile.conventions.tracker)
        with BatchGitReader(repo, rev=rev) as reader:
            content = reader.read_text(tracker_rel)
        if content is None:
            raise FileNotFoundError(f"Tracker '{tracker_rel}' not found at {rev} in {repo}")
        return parse_action_tracking_markdown(content, profile)

    def load_unverified_claims(
        self,
        repo: Path,
        profile: TargetProfile,
        *,
        rev: str = "HEAD",
    ) -> list[TrackedClaim]:
        return [
            c
            for c in self.load_all_claims(repo, profile, rev=rev)
            if c.status.strip().lower() == "unverified"
        ]

    def parse_test_output(self, output: str) -> tuple[int, int] | None:
        """Parse OA `probe.ps1` parallel summary line into `(passed, failed)`."""
        matches = list(_OA_SUMMARY_RE.finditer(output))
        if not matches:
            return None
        last = matches[-1]
        return int(last.group(2)), int(last.group(3))
