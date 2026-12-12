"""JavaScript Tree-sitter filter for project identifiers, comments, and literals."""

from __future__ import annotations

from tree_sitter import Language, Node, Parser
import tree_sitter_javascript

from testagent.privacy.filters.base import FilterContext, Span, byte_to_char_map

_JS_LANGUAGE = Language(tree_sitter_javascript.language())

_JS_BUILTINS = frozenset(
    {
        "window",
        "document",
        "console",
        "JSON",
        "Math",
        "Promise",
        "fetch",
        "Array",
        "Object",
        "String",
        "Number",
        "Boolean",
        "Map",
        "Set",
        "WeakMap",
        "WeakSet",
        "Error",
        "TypeError",
        "RegExp",
        "Date",
        "URL",
        "URLSearchParams",
        "Headers",
        "Response",
        "Request",
        "AbortController",
        "FormData",
        "Blob",
        "File",
        "Event",
        "CustomEvent",
        "HTMLElement",
        "Node",
        "DOMParser",
        "localStorage",
        "sessionStorage",
        "location",
        "history",
        "navigator",
        "setTimeout",
        "clearTimeout",
        "setInterval",
        "clearInterval",
        "requestAnimationFrame",
        "parseInt",
        "parseFloat",
        "isNaN",
        "isFinite",
        "encodeURIComponent",
        "decodeURIComponent",
        "undefined",
        "NaN",
        "Infinity",
        "this",
        "super",
        "arguments",
        "module",
        "exports",
        "require",
        "globalThis",
        "length",
        "push",
        "pop",
        "map",
        "filter",
        "reduce",
        "forEach",
        "find",
        "some",
        "every",
        "includes",
        "join",
        "split",
        "trim",
        "replace",
        "slice",
        "keys",
        "values",
        "entries",
        "assign",
        "stringify",
        "parse",
        "then",
        "catch",
        "finally",
        "resolve",
        "reject",
        "all",
        "textContent",
        "innerHTML",
        "addEventListener",
        "removeEventListener",
        "querySelector",
        "querySelectorAll",
        "getElementById",
        "createElement",
        "appendChild",
        "dataset",
        "classList",
        "add",
        "remove",
        "toggle",
        "contains",
        "value",
        "ok",
        "status",
        "json",
        "text",
        "log",
        "warn",
        "error",
    }
)


def _walk_nodes(root: Node):
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        for child in reversed(node.children):
            stack.append(child)


def _collect_js_declared_symbols(root: Node, src_bytes: bytes) -> set[str]:
    declared: set[str] = set()
    for node in _walk_nodes(root):
        if node.type in ("function_declaration", "class_declaration", "method_definition"):
            name_node = node.child_by_field_name("name")
            if name_node is not None:
                declared.add(src_bytes[name_node.start_byte : name_node.end_byte].decode("utf-8", errors="replace"))
        elif node.type == "variable_declarator":
            name_node = node.child_by_field_name("name")
            if name_node is not None and name_node.type == "identifier":
                declared.add(src_bytes[name_node.start_byte : name_node.end_byte].decode("utf-8", errors="replace"))
        elif node.type == "formal_parameters":
            for child in node.children:
                if child.type == "identifier":
                    declared.add(src_bytes[child.start_byte : child.end_byte].decode("utf-8", errors="replace"))
    return declared


def build_js_project_symbols(js_files: dict[str, str]) -> set[str]:
    """Collect declared JavaScript identifiers across `.js`/`.mjs` files."""
    parser = Parser(_JS_LANGUAGE)
    syms: set[str] = set()
    for text in js_files.values():
        b = text.encode("utf-8")
        tree = parser.parse(b)
        syms.update(_collect_js_declared_symbols(tree.root_node, b))
    return syms


class JsTreeSitterFilter:
    """Detects JavaScript `code_identifier` and `comment_doc_literal` spans via tree-sitter."""

    name = "js_treesitter"
    categories = ("code_identifier", "comment_doc_literal")
    languages = ("javascript",)

    def __init__(self) -> None:
        self._parser = Parser(_JS_LANGUAGE)

    def detect(self, text: str, lang: str, ctx: FilterContext) -> list[Span] | None:
        src_bytes = text.encode("utf-8")
        tree = self._parser.parse(src_bytes)
        if tree.root_node.type == "ERROR" or any(c.type == "ERROR" for c in tree.root_node.children):
            return None

        b2c = byte_to_char_map(text)
        local_syms = _collect_js_declared_symbols(tree.root_node, src_bytes)
        project_syms = (set(ctx.project_symbols) | local_syms) - set(ctx.external_allowlist) - _JS_BUILTINS

        spans: list[Span] = []
        # Traverse without descending into strings/comments/template_strings so strings stay single outer spans.
        stack = [tree.root_node]
        while stack:
            node = stack.pop()
            if node.type in ("comment", "string", "template_string"):
                s = b2c[node.start_byte]
                e = b2c[node.end_byte]
                spans.append(Span(s, e, "comment_doc_literal", node.type))
                continue
            if node.type in ("identifier", "property_identifier", "shorthand_property_identifier"):
                ident = src_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")
                if ident in project_syms:
                    s = b2c[node.start_byte]
                    e = b2c[node.end_byte]
                    spans.append(Span(s, e, "code_identifier", node.type))
                continue
            for child in reversed(node.children):
                stack.append(child)

        return spans
