"""Python AST + tokenize filter for project identifiers, comments, and literals."""

from __future__ import annotations

import ast
import builtins
import io
import keyword
from pathlib import Path
import tokenize

from testagent.privacy.filters.base import FilterContext, Span, build_line_starts, rowcol_to_offset

_BUILTIN_NAMES = frozenset(dir(builtins)) | frozenset({"self", "cls"})


def _collect_symbols_from_tree(tree: ast.AST) -> tuple[set[str], set[str]]:
    """Return `(defined_symbols, external_imported_names)` from a Python AST."""
    defined: set[str] = set()
    imported_modules_local: set[str] = set()
    external_names: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            defined.add(node.name)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                all_args = (
                    list(node.args.posonlyargs)
                    + list(node.args.args)
                    + list(node.args.kwonlyargs)
                )
                if node.args.vararg:
                    all_args.append(node.args.vararg)
                if node.args.kwarg:
                    all_args.append(node.args.kwarg)
                for a in all_args:
                    if a.arg not in ("self", "cls"):
                        defined.add(a.arg)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            defined.add(node.id)
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "self":
            defined.add(node.attr)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            defined.add(node.name)
        elif isinstance(node, ast.alias):
            bound = node.asname or node.name.split(".")[0]
            imported_modules_local.add(bound)
            external_names.add(bound)

    return defined, external_names


def build_python_project_symbols(py_files: dict[str, str]) -> set[str]:
    """Collect project-defined Python identifiers across all `.py` files."""
    module_stems = {Path(p).stem for p in py_files if Path(p).stem != "__init__"}
    pkg_roots = {p.replace("\\", "/").split("/")[0] for p in py_files if "/" in p.replace("\\", "/")}
    project_syms: set[str] = set(module_stems) | set(pkg_roots)

    for text in py_files.values():
        try:
            tree = ast.parse(text)
        except SyntaxError:
            continue
        defined, _ = _collect_symbols_from_tree(tree)
        project_syms.update(defined)
    return project_syms


def _file_external_names(tree: ast.AST, project_roots: set[str]) -> set[str]:
    external: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                if top not in project_roots:
                    external.add(alias.asname or top)
        elif isinstance(node, ast.ImportFrom):
            top = (node.module or "").split(".")[0]
            if node.level == 0 and top and top not in project_roots:
                for alias in node.names:
                    if alias.name != "*":
                        external.add(alias.asname or alias.name)
    return external


class PyAstFilter:
    """Detects Python `code_identifier` and `comment_doc_literal` spans preserving exact offsets."""

    name = "py_ast"
    categories = ("code_identifier", "comment_doc_literal")
    languages = ("python",)

    def detect(self, text: str, lang: str, ctx: FilterContext) -> list[Span] | None:
        try:
            tree = ast.parse(text)
        except SyntaxError:
            return None

        local_defined, _ = _collect_symbols_from_tree(tree)
        project_syms = set(ctx.project_symbols) | local_defined
        external = _file_external_names(tree, project_syms) | set(ctx.external_allowlist)

        line_starts = build_line_starts(text)
        spans: list[Span] = []

        fstring_depth = 0
        fstring_start_off = 0

        try:
            tokens = list(tokenize.generate_tokens(io.StringIO(text).readline))
        except (tokenize.TokenError, IndentationError):
            return None

        fstring_start_tok = getattr(tokenize, "FSTRING_START", -1)
        fstring_end_tok = getattr(tokenize, "FSTRING_END", -1)

        for tok in tokens:
            ttype = tok.type
            if ttype == fstring_start_tok:
                if fstring_depth == 0:
                    fstring_start_off = rowcol_to_offset(line_starts, tok.start[0], tok.start[1])
                fstring_depth += 1
                continue
            if ttype == fstring_end_tok:
                fstring_depth = max(0, fstring_depth - 1)
                if fstring_depth == 0:
                    end_off = rowcol_to_offset(line_starts, tok.end[0], tok.end[1])
                    spans.append(Span(fstring_start_off, end_off, "comment_doc_literal", "fstring"))
                continue
            if fstring_depth > 0:
                continue

            if ttype == tokenize.COMMENT:
                s = rowcol_to_offset(line_starts, tok.start[0], tok.start[1])
                e = rowcol_to_offset(line_starts, tok.end[0], tok.end[1])
                spans.append(Span(s, e, "comment_doc_literal", "comment"))
            elif ttype == tokenize.STRING:
                s = rowcol_to_offset(line_starts, tok.start[0], tok.start[1])
                e = rowcol_to_offset(line_starts, tok.end[0], tok.end[1])
                spans.append(Span(s, e, "comment_doc_literal", "string"))
            elif ttype == tokenize.NAME:
                name = tok.string
                if (
                    keyword.iskeyword(name)
                    or name in _BUILTIN_NAMES
                    or (name.startswith("__") and name.endswith("__"))
                    or name in external
                ):
                    continue
                if name in project_syms:
                    s = rowcol_to_offset(line_starts, tok.start[0], tok.start[1])
                    e = rowcol_to_offset(line_starts, tok.end[0], tok.end[1])
                    spans.append(Span(s, e, "code_identifier", "identifier"))

        return spans
