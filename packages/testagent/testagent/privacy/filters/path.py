"""Prose/markdown line-preserving filter, path pseudonymizer, and Python skeleton filter."""

from __future__ import annotations

import ast
from pathlib import PurePosixPath
from typing import Callable

from testagent.privacy.classify import normalize_relpath
from testagent.privacy.filters.base import FilterContext, Span

_PATH_ALLOWLIST = frozenset({"tests", "test", "src", "__init__.py", "static", "js", "css"})


class MarkdownProseFilter:
    """Marks non-empty lines of markdown/prose documents as `comment_doc_literal` spans."""

    name = "markdown_prose"
    categories = ("comment_doc_literal",)
    languages = ("markdown",)

    def detect(self, text: str, lang: str, ctx: FilterContext) -> list[Span]:
        spans: list[Span] = []
        pos = 0
        for line in text.splitlines(keepends=True):
            stripped = line.rstrip("\r\n")
            if stripped.strip():
                spans.append(Span(pos, pos + len(stripped), "comment_doc_literal", "prose_line"))
            pos += len(line)
        return spans


def pseudonymize_relpath(relpath: str, tokenize_segment: Callable[[str], str]) -> str:
    """Pseudonymize path segments while keeping extensions and generic directory names."""
    norm = normalize_relpath(relpath)
    parts = PurePosixPath(norm).parts
    if not parts:
        return norm
    out_parts: list[str] = []
    for idx, part in enumerate(parts):
        is_last = idx == len(parts) - 1
        if part in _PATH_ALLOWLIST:
            out_parts.append(part)
            continue
        if is_last:
            p = PurePosixPath(part)
            stem = p.stem
            suffix = p.suffix
            if stem in _PATH_ALLOWLIST:
                out_parts.append(part)
            else:
                out_parts.append(f"{tokenize_segment(stem)}{suffix}")
        else:
            out_parts.append(tokenize_segment(part))
    return "/".join(out_parts)


def make_python_skeleton(text: str) -> str | None:
    """Return a line-count-preserving Python skeleton (`abstracted` level) or None on SyntaxError."""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return None

    keep_lines: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            keep_lines.add(node.lineno)
            for dec in node.decorator_list:
                keep_lines.add(dec.lineno)
        elif isinstance(node, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.With, ast.AsyncWith, ast.Return, ast.Raise)):
            keep_lines.add(node.lineno)

    lines = text.splitlines(keepends=True)
    out: list[str] = []
    for idx, line in enumerate(lines, start=1):
        eol = "\r\n" if line.endswith("\r\n") else ("\n" if line.endswith("\n") else "")
        body = line[: len(line) - len(eol)]
        if idx in keep_lines:
            out.append(body + eol)
        elif body.strip():
            indent = body[: len(body) - len(body.lstrip(" \t"))]
            out.append(f"{indent}...{eol}")
        else:
            out.append(eol)
    return "".join(out)
