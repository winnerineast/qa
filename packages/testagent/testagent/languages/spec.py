"""Declarative LanguageSpec contract with fail-closed dynamic Tree-sitter loading."""

from __future__ import annotations

from dataclasses import dataclass, field
import importlib
from typing import Any


@dataclass(frozen=True)
class LanguageSpec:
    """Declarative specification for syntax-aware filtering, header extraction, and repro checks."""

    name: str
    extensions: tuple[str, ...]
    tree_sitter_module: str
    tree_sitter_lang_attr: str = "language"
    comment_prefix: str = "//"
    identifier_node_types: frozenset[str] = frozenset({"identifier"})
    decl_node_types: frozenset[str] = frozenset()
    comment_node_types: frozenset[str] = frozenset({"comment"})
    string_node_types: frozenset[str] = frozenset({"string"})
    import_node_types: frozenset[str] = frozenset()
    top_decl_node_types: frozenset[str] = frozenset()
    builtin_names: frozenset[str] = frozenset()
    repro_filename_template: str = "tests/_testagent_repro_{idx}"
    static_only_imports: frozenset[str] = frozenset()
    extra: dict[str, Any] = field(default_factory=dict)

    def load_language(self) -> Any | None:
        """Dynamically load compiled Tree-sitter `Language`, returning None if unavailable."""
        try:
            from tree_sitter import Language

            mod = importlib.import_module(self.tree_sitter_module)
            fn = getattr(mod, self.tree_sitter_lang_attr)
            return Language(fn())
        except (ImportError, AttributeError, OSError, TypeError, ValueError):
            return None

    def parse_tree(self, src_bytes: bytes) -> Any | None:
        """Parse UTF-8 bytes into a Tree-sitter Tree, returning None if grammar is unavailable."""
        lang = self.load_language()
        if lang is None:
            return None
        from tree_sitter import Parser

        parser = Parser(lang)
        return parser.parse(src_bytes)
