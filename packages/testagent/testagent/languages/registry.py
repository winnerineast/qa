"""Built-in LanguageSpec registry and universal Tree-sitter header extractor."""

from __future__ import annotations

from pathlib import PurePosixPath

from testagent.languages.spec import LanguageSpec

_PY_SPEC = LanguageSpec(
    name="python",
    extensions=(".py", ".pyw"),
    tree_sitter_module="tree_sitter_python",
    comment_prefix="#",
    identifier_node_types=frozenset({"identifier"}),
    comment_node_types=frozenset({"comment"}),
    string_node_types=frozenset({"string"}),
    import_node_types=frozenset({"import_statement", "import_from_statement"}),
    top_decl_node_types=frozenset(
        {
            "function_definition",
            "async_function_definition",
            "class_definition",
            "expression_statement",
            "assignment",
            "decorated_definition",
        }
    ),
    repro_filename_template="tests/_testagent_repro_{idx}.py",
    static_only_imports=frozenset({"ast", "tokenize"}),
)

_JS_SPEC = LanguageSpec(
    name="javascript",
    extensions=(".js", ".mjs", ".cjs"),
    tree_sitter_module="tree_sitter_javascript",
    comment_prefix="//",
    identifier_node_types=frozenset({"identifier", "property_identifier", "shorthand_property_identifier"}),
    comment_node_types=frozenset({"comment"}),
    string_node_types=frozenset({"string", "template_string"}),
    import_node_types=frozenset({"import_statement"}),
    top_decl_node_types=frozenset(
        {"function_declaration", "class_declaration", "lexical_declaration", "variable_declaration", "export_statement"}
    ),
    repro_filename_template="tests/_testagent_repro_{idx}.test.js",
    static_only_imports=frozenset({"fs", "node:fs", "acorn", "@babel/parser", "espree"}),
)

_TS_BUILTINS = frozenset(
    {
        "console", "window", "document", "JSON", "Math", "Promise", "Array", "Object", "String", "Number",
        "Boolean", "Map", "Set", "Error", "RegExp", "Date", "Record", "Partial", "Required", "Readonly",
        "Pick", "Omit", "Exclude", "Extract", "ReturnType", "Parameters", "unknown", "never", "any", "void",
        "string", "number", "boolean", "object", "undefined", "null", "true", "false", "length", "push",
        "map", "filter", "reduce", "forEach", "includes", "join", "split", "trim", "slice", "keys", "values",
        "entries", "stringify", "parse", "then", "catch", "finally", "resolve", "reject", "log", "warn", "error",
    }
)

_TS_SPEC = LanguageSpec(
    name="typescript",
    extensions=(".ts", ".tsx"),
    tree_sitter_module="tree_sitter_typescript",
    tree_sitter_lang_attr="language_typescript",
    comment_prefix="//",
    identifier_node_types=frozenset(
        {"identifier", "property_identifier", "shorthand_property_identifier", "type_identifier"}
    ),
    decl_node_types=frozenset(
        {
            "function_declaration",
            "class_declaration",
            "interface_declaration",
            "type_alias_declaration",
            "method_definition",
            "variable_declarator",
            "required_parameter",
            "optional_parameter",
        }
    ),
    comment_node_types=frozenset({"comment"}),
    string_node_types=frozenset({"string", "template_string"}),
    import_node_types=frozenset({"import_statement"}),
    top_decl_node_types=frozenset(
        {
            "import_statement",
            "export_statement",
            "interface_declaration",
            "type_alias_declaration",
            "lexical_declaration",
            "function_declaration",
            "class_declaration",
        }
    ),
    builtin_names=_TS_BUILTINS,
    repro_filename_template="tests/_testagent_repro_{idx}.test.ts",
    static_only_imports=frozenset({"fs", "node:fs", "typescript"}),
)

_GO_BUILTINS = frozenset(
    {
        "fmt", "os", "io", "bytes", "strings", "strconv", "errors", "context", "time", "sync", "json", "http",
        "path", "filepath", "sort", "math", "log", "testing", "regexp", "bufio", "reflect", "len", "cap",
        "make", "new", "append", "copy", "close", "delete", "complex", "real", "imag", "clear", "min", "max",
        "panic", "recover", "print", "println", "error", "string", "bool", "byte", "rune", "any", "comparable",
        "int", "int8", "int16", "int32", "int64", "uint", "uint8", "uint16", "uint32", "uint64", "uintptr",
        "float32", "float64", "nil", "true", "false", "iota", "Error", "String", "Printf", "Sprintf", "Errorf",
        "Fatalf", "Errorf", "Fatal", "Fail", "FailNow", "Helper", "Logf", "Run", "Background", "TODO",
    }
)

_GO_SPEC = LanguageSpec(
    name="go",
    extensions=(".go",),
    tree_sitter_module="tree_sitter_go",
    comment_prefix="//",
    identifier_node_types=frozenset({"identifier", "type_identifier", "field_identifier", "package_identifier"}),
    decl_node_types=frozenset(
        {
            "function_declaration",
            "method_declaration",
            "type_spec",
            "const_spec",
            "var_spec",
            "field_declaration",
            "parameter_declaration",
            "short_var_declaration",
        }
    ),
    comment_node_types=frozenset({"comment"}),
    string_node_types=frozenset({"interpreted_string_literal", "raw_string_literal", "rune_literal"}),
    import_node_types=frozenset({"package_clause", "import_declaration"}),
    top_decl_node_types=frozenset(
        {
            "package_clause",
            "import_declaration",
            "const_declaration",
            "var_declaration",
            "type_declaration",
            "function_declaration",
            "method_declaration",
        }
    ),
    builtin_names=_GO_BUILTINS,
    repro_filename_template="{dir}/_testagent_repro_{idx}_test.go",
    static_only_imports=frozenset({"go/ast", "go/parser", "go/token"}),
)

_RUST_BUILTINS = frozenset(
    {
        "std", "core", "alloc", "Option", "Some", "None", "Result", "Ok", "Err", "Vec", "String", "str",
        "Box", "Rc", "Arc", "HashMap", "HashSet", "BTreeMap", "BTreeSet", "bool", "char", "usize", "isize",
        "u8", "u16", "u32", "u64", "u128", "i8", "i16", "i32", "i64", "i128", "f32", "f64", "Self", "self",
        "println", "format", "vec", "assert", "assert_eq", "assert_ne", "unwrap", "expect", "clone", "to_string",
        "into", "from", "len", "is_empty", "iter", "collect", "map", "filter", "Default", "Clone", "Debug",
    }
)

_RUST_SPEC = LanguageSpec(
    name="rust",
    extensions=(".rs",),
    tree_sitter_module="tree_sitter_rust",
    comment_prefix="//",
    identifier_node_types=frozenset({"identifier", "type_identifier", "field_identifier"}),
    decl_node_types=frozenset(
        {"function_item", "struct_item", "enum_item", "trait_item", "const_item", "static_item", "type_item", "let_declaration", "parameter", "field_declaration"}
    ),
    comment_node_types=frozenset({"line_comment", "block_comment"}),
    string_node_types=frozenset({"string_literal", "raw_string_literal"}),
    import_node_types=frozenset({"use_declaration"}),
    top_decl_node_types=frozenset(
        {"use_declaration", "const_item", "static_item", "struct_item", "enum_item", "trait_item", "impl_item", "function_item", "type_item"}
    ),
    builtin_names=_RUST_BUILTINS,
    repro_filename_template="tests/_testagent_repro_{idx}.rs",
)

_JAVA_BUILTINS = frozenset(
    {
        "java", "lang", "util", "io", "String", "Object", "Integer", "Long", "Double", "Boolean", "List", "Map",
        "Set", "Optional", "System", "out", "println", "Override", "Test", "void", "null", "true", "false",
        "this", "super", "RuntimeException", "Exception", "IllegalArgumentException", "IllegalStateException",
    }
)

_JAVA_SPEC = LanguageSpec(
    name="java",
    extensions=(".java",),
    tree_sitter_module="tree_sitter_java",
    comment_prefix="//",
    identifier_node_types=frozenset({"identifier", "type_identifier"}),
    decl_node_types=frozenset(
        {"class_declaration", "interface_declaration", "method_declaration", "variable_declarator", "formal_parameter", "field_declaration"}
    ),
    comment_node_types=frozenset({"line_comment", "block_comment"}),
    string_node_types=frozenset({"string_literal", "text_block"}),
    import_node_types=frozenset({"package_declaration", "import_declaration"}),
    top_decl_node_types=frozenset(
        {"package_declaration", "import_declaration", "class_declaration", "interface_declaration", "enum_declaration", "record_declaration"}
    ),
    builtin_names=_JAVA_BUILTINS,
    repro_filename_template="src/test/java/TestAgentRepro{idx}Test.java",
)

_SPECS: tuple[LanguageSpec, ...] = (_PY_SPEC, _JS_SPEC, _TS_SPEC, _GO_SPEC, _RUST_SPEC, _JAVA_SPEC)
_BY_NAME: dict[str, LanguageSpec] = {s.name: s for s in _SPECS}
_BY_EXT: dict[str, LanguageSpec] = {ext: s for s in _SPECS for ext in s.extensions}

CODE_LANGUAGES: frozenset[str] = frozenset(_BY_NAME.keys())


def list_language_specs() -> tuple[LanguageSpec, ...]:
    """Return all registered language specs."""
    return _SPECS


def get_language_spec(name_or_path: str) -> LanguageSpec | None:
    """Look up a `LanguageSpec` by language name or file path/extension."""
    key = name_or_path.strip().lower()
    if key in _BY_NAME:
        return _BY_NAME[key]
    suffix = PurePosixPath(key.replace("\\", "/")).suffix.lower()
    return _BY_EXT.get(suffix)


def detect_code_language(relpath: str) -> str | None:
    """Return registered code language name for `relpath`, or None if prose/other."""
    spec = get_language_spec(relpath)
    return spec.name if spec is not None else None


def extract_header_excerpt(filtered_text: str, language: str, *, before_line: int, max_chars: int) -> str:
    """Extract top-level imports and declarations before `before_line` from already-filtered source."""
    if before_line <= 1 or max_chars < 64:
        return ""
    spec = get_language_spec(language)
    if spec is None:
        return ""
    lines = filtered_text.splitlines()
    if not lines:
        return ""

    src_bytes = filtered_text.encode("utf-8", errors="replace")
    tree = spec.parse_tree(src_bytes)
    if tree is None:
        return ""

    upper_idx = min(len(lines), before_line - 1)
    selected_lines: list[int] = []
    seen_ln: set[int] = set()

    for child in tree.root_node.children:
        start_ln = child.start_point[0] + 1
        end_ln = child.end_point[0] + 1
        if start_ln > upper_idx:
            break
        if child.type in spec.import_node_types:
            cap_end = min(upper_idx, end_ln, start_ln + 15)
            for ln in range(start_ln, cap_end + 1):
                if ln not in seen_ln:
                    seen_ln.add(ln)
                    selected_lines.append(ln)
        elif child.type in spec.top_decl_node_types:
            if child.type in {"expression_statement"}:
                first_sub = child.children[0].type if child.children else ""
                if first_sub != "assignment":
                    continue
            if start_ln not in seen_ln:
                seen_ln.add(start_ln)
                selected_lines.append(start_ln)

    if not selected_lines:
        return ""

    overhead = 32
    budget = max(0, max_chars - overhead)
    kept: list[str] = []
    used = 0
    last_ln = 0
    for ln in selected_lines:
        entry = f"L{ln}: {lines[ln - 1]}\n"
        if used + len(entry) > budget:
            break
        kept.append(entry)
        used += len(entry)
        last_ln = ln
    if not kept:
        return ""
    pfx = spec.comment_prefix
    return f"{pfx} [L1..L{last_ln}]\n{''.join(kept)}{pfx} [...]\n"
