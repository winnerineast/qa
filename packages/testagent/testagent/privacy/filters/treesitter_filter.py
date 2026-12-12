"""Generic LanguageSpec-driven Tree-sitter filter for multi-language privacy redaction."""

from __future__ import annotations

from typing import Sequence

from testagent.languages import LanguageSpec, get_language_spec
from testagent.privacy.filters.base import FilterContext, Span, byte_to_char_map


def _walk_nodes(root):
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        for child in reversed(node.children):
            stack.append(child)


def _collect_declared_symbols(root, src_bytes: bytes, spec: LanguageSpec) -> set[str]:
    declared: set[str] = set()
    for node in _walk_nodes(root):
        if spec.decl_node_types and node.type not in spec.decl_node_types:
            continue
        name_node = node.child_by_field_name("name")
        if name_node is not None and name_node.type in spec.identifier_node_types:
            declared.add(src_bytes[name_node.start_byte : name_node.end_byte].decode("utf-8", errors="replace"))
            continue
        for child in node.children:
            if child.type in spec.identifier_node_types:
                declared.add(src_bytes[child.start_byte : child.end_byte].decode("utf-8", errors="replace"))
    return declared


def build_treesitter_project_symbols(files_by_lang: Sequence[tuple[str, str]]) -> set[str]:
    """Collect declared project symbols across files `(language, source_text)` via LanguageSpec."""
    syms: set[str] = set()
    for lang, text in files_by_lang:
        spec = get_language_spec(lang)
        if spec is None:
            continue
        src_bytes = text.encode("utf-8", errors="replace")
        tree = spec.parse_tree(src_bytes)
        if tree is None:
            continue
        syms.update(_collect_declared_symbols(tree.root_node, src_bytes, spec))
    return syms


class TreeSitterLanguageFilter:
    """Detects `code_identifier` and `comment_doc_literal` spans across LanguageSpec languages."""

    name = "treesitter_lang"
    categories = ("code_identifier", "comment_doc_literal")
    languages = ("go", "typescript", "rust", "java")

    def detect(self, text: str, lang: str, ctx: FilterContext) -> list[Span] | None:
        spec = get_language_spec(lang)
        if spec is None:
            return None
        src_bytes = text.encode("utf-8", errors="replace")
        tree = spec.parse_tree(src_bytes)
        if tree is None:
            return None
        if tree.root_node.has_error or tree.root_node.type == "ERROR":
            return None

        b2c = byte_to_char_map(text)
        local_syms = _collect_declared_symbols(tree.root_node, src_bytes, spec)
        project_syms = (set(ctx.project_symbols) | local_syms) - set(ctx.external_allowlist) - spec.builtin_names

        spans: list[Span] = []
        comment_and_string = spec.comment_node_types | spec.string_node_types
        stack = [tree.root_node]
        while stack:
            node = stack.pop()
            if node.type in comment_and_string:
                s = b2c[node.start_byte]
                e = b2c[node.end_byte]
                if e > s:
                    kind = "comment" if node.type in spec.comment_node_types else "string"
                    spans.append(Span(s, e, "comment_doc_literal", kind))
                continue
            if node.type in spec.identifier_node_types:
                ident = src_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")
                if ident in project_syms:
                    s = b2c[node.start_byte]
                    e = b2c[node.end_byte]
                    if e > s:
                        spans.append(Span(s, e, "code_identifier", node.type))
                continue
            for child in reversed(node.children):
                stack.append(child)

        return spans
