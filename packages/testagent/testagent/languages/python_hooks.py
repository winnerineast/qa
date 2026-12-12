"""Language-specific static diagnostic post-processing hooks (Python `F821`)."""

from __future__ import annotations

import ast
from pathlib import Path
import re

_UNDEFINED_NAME_RE = re.compile(r"Undefined name `([^`]+)`")


def _parse_python_cached(
    file_path: Path, cache: dict[Path, tuple[bool, ast.AST | None]]
) -> tuple[bool, ast.AST | None]:
    cached = cache.get(file_path)
    if cached is not None:
        return cached
    try:
        src = file_path.read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(src, filename=str(file_path))
    except (OSError, SyntaxError):
        res: tuple[bool, ast.AST | None] = (False, None)
        cache[file_path] = res
        return res

    has_future = any(
        isinstance(stmt, ast.ImportFrom)
        and stmt.module == "__future__"
        and any(alias.name == "annotations" for alias in stmt.names)
        for stmt in tree.body
    )
    res = (has_future, tree)
    cache[file_path] = res
    return res


def is_annotation_only_f821(
    file_path: Path,
    line_no: int,
    message: str,
    cache: dict[Path, tuple[bool, ast.AST | None]],
) -> bool:
    """Return True if all `F821` symbol uses on `line_no` are deferred type annotations."""
    m = _UNDEFINED_NAME_RE.search(message)
    if not m or file_path.suffix.lower() != ".py" or not file_path.is_file():
        return False
    symbol = m.group(1)
    has_future, tree = _parse_python_cached(file_path, cache)
    if tree is None:
        return False

    hits: list[bool] = []

    def _visit(node: ast.AST, *, in_func: bool, in_ann: bool, in_local_ann: bool) -> None:
        if isinstance(node, ast.Name) and node.id == symbol:
            start_ln = getattr(node, "lineno", 0)
            end_ln = getattr(node, "end_lineno", None) or start_ln
            if start_ln <= line_no <= end_ln:
                deferred = (has_future and in_ann) or in_local_ann
                hits.append(deferred)
            return

        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                _visit(dec, in_func=in_func, in_ann=in_ann, in_local_ann=in_local_ann)
            all_args = [
                *node.args.posonlyargs,
                *node.args.args,
                *node.args.kwonlyargs,
            ]
            if node.args.vararg is not None:
                all_args.append(node.args.vararg)
            if node.args.kwarg is not None:
                all_args.append(node.args.kwarg)
            for arg in all_args:
                if arg.annotation is not None:
                    _visit(arg.annotation, in_func=True, in_ann=True, in_local_ann=in_local_ann)
            for dflt in [*node.args.defaults, *node.args.kw_defaults]:
                if dflt is not None:
                    _visit(dflt, in_func=in_func, in_ann=in_ann, in_local_ann=in_local_ann)
            if node.returns is not None:
                _visit(node.returns, in_func=True, in_ann=True, in_local_ann=in_local_ann)
            for stmt in node.body:
                _visit(stmt, in_func=True, in_ann=False, in_local_ann=False)
            return

        if isinstance(node, ast.AnnAssign):
            _visit(node.target, in_func=in_func, in_ann=in_ann, in_local_ann=in_local_ann)
            _visit(node.annotation, in_func=in_func, in_ann=True, in_local_ann=in_local_ann or in_func)
            if node.value is not None:
                _visit(node.value, in_func=in_func, in_ann=in_ann, in_local_ann=in_local_ann)
            return

        for child in ast.iter_child_nodes(node):
            _visit(child, in_func=in_func, in_ann=in_ann, in_local_ann=in_local_ann)

    _visit(tree, in_func=False, in_ann=False, in_local_ann=False)
    return bool(hits) and all(hits)
