"""Polyglot Tree-sitter ArchMap builder, Tarjan SCC cycle detector, and git co-change miner."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
import hashlib
from pathlib import Path, PurePosixPath
import posixpath
import re
import subprocess
from typing import Any

from testagent.arch.fr_matrix import build_fr_design_matrix, tarjan_sccs
from testagent.contracts import (
    ArchConfig,
    ArchDependencyEdge,
    ArchLayerRule,
    ArchMap,
    ArchMetrics,
    ArchModuleNode,
)
from testagent.languages import detect_code_language, get_language_spec
from testagent.paths import get_target_dir
from testagent.privacy.classify import match_glob, normalize_relpath

_BARREL_NAMES: frozenset[str] = frozenset(
    {"__init__.py", "index.ts", "index.tsx", "index.js", "index.jsx", "index.mjs", "mod.rs"}
)
_ENTRYPOINT_NAMES: frozenset[str] = frozenset(
    {"__main__.py", "main.py", "cli.py", "app.py", "server.py", "wsgi.py", "asgi.py", "manage.py", "conftest.py", "main.go", "main.rs", "index.ts", "index.js", "main.ts", "main.js"}
)
_ENTRYPOINT_TEXT_RE = re.compile(
    r"""if\s+__name__\s*==\s*['"]__main__['"]|^\s*func\s+main\s*\(|^\s*fn\s+main\s*\(|public\s+static\s+void\s+main\s*\(""",
    re.MULTILINE,
)

_ENV_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"""os\.environ\.get\(\s*["']([A-Z][A-Z0-9_]{1,63})["']"""),
    re.compile(r"""os\.environ\[\s*["']([A-Z][A-Z0-9_]{1,63})["']\s*\]"""),
    re.compile(r"""os\.getenv\(\s*["']([A-Z][A-Z0-9_]{1,63})["']"""),
    re.compile(r"""process\.env\.([A-Z][A-Z0-9_]{1,63})\b"""),
    re.compile(r"""os\.Getenv\(\s*["']([A-Z][A-Z0-9_]{1,63})["']\s*\)"""),
)

_JS_REQUIRE_RE = re.compile(r"""\brequire\(\s*["']([^"']+)["']\s*\)""")
_GO_MOD_RE = re.compile(r"""^\s*module\s+(\S+)\s*$""", re.MULTILINE)
_HTML_SCRIPT_SRC_RE = re.compile(r"""<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_HTML_TEMPLATE_EXTS: frozenset[str] = frozenset({".html", ".htm", ".jinja", ".jinja2", ".j2", ".ejs", ".hbs"})

_FN_NODE_TYPES: dict[str, frozenset[str]] = {
    "python": frozenset({"function_definition", "async_function_definition"}),
    "javascript": frozenset({"function_declaration", "method_definition", "arrow_function", "function_expression"}),
    "typescript": frozenset({"function_declaration", "method_definition", "arrow_function", "function_expression"}),
    "go": frozenset({"function_declaration", "method_declaration"}),
    "rust": frozenset({"function_item"}),
    "java": frozenset({"method_declaration"}),
}

_NUMBER_NODE_TYPES: frozenset[str] = frozenset(
    {"integer", "float", "number", "int_literal", "float_literal", "integer_literal", "decimal_integer_literal"}
)


@dataclass
class DuplicateCluster:
    """Group of structurally identical functions above `duplicate_min_lines`."""

    digest: str
    locations: list[tuple[str, int, int, str]]  # (module, line_start, line_end, func_name)


@dataclass
class TemporalCoupling:
    """Cross-directory git co-change pair exceeding thresholds."""

    module_a: str
    module_b: str
    co_changes: int
    ratio: float


def arch_map_path(target: str) -> Path:
    """Return persisted `ArchMap` JSON path under `TESTAGENT_HOME/<target>/arch/`."""
    return get_target_dir(target) / "arch" / "arch_map.json"


def save_arch_map(arch_map: ArchMap) -> Path:
    """Persist an `ArchMap` atomically as UTF-8 JSON outside target repo."""
    path = arch_map_path(arch_map.target)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(arch_map.model_dump_json(indent=2), encoding="utf-8")
    return path


def load_arch_map(target: str) -> ArchMap | None:
    """Load persisted `ArchMap` for `target`, returning None when absent."""
    path = arch_map_path(target)
    if not path.is_file():
        return None
    return ArchMap.model_validate_json(path.read_text(encoding="utf-8"))


def _read_go_module_name(repo_dir: Path) -> str | None:
    gomod = repo_dir / "go.mod"
    if not gomod.is_file():
        return None
    text = gomod.read_text(encoding="utf-8", errors="replace")
    m = _GO_MOD_RE.search(text)
    return m.group(1).strip() if m else None


def _node_text(node: Any, src_bytes: bytes) -> str:
    return src_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _walk_nodes(root: Any):
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        children = getattr(node, "children", ())
        for child in reversed(children):
            stack.append(child)


def _strip_quotes(raw: str) -> str:
    txt = raw.strip()
    if len(txt) >= 2 and txt[0] in {'"', "'", "`"} and txt[-1] == txt[0]:
        return txt[1:-1]
    return txt


def _extract_python_imports(tree: Any, src_bytes: bytes, relpath: str, known: set[str]) -> list[str]:
    targets: list[str] = []
    cur_dir = PurePosixPath(relpath).parent.as_posix()
    roots = ("", "src")

    def _try_resolve_dotted(dotted: str) -> list[str]:
        parts = [p for p in dotted.split(".") if p]
        out: list[str] = []
        for root in roots:
            prefix = f"{root}/" if root else ""
            # Match exact module file or package __init__ without collapsing missing submodules onto __init__.py
            cand_paths = [
                f"{prefix}{'/'.join(parts)}.py",
                f"{prefix}{'/'.join(parts)}/__init__.py",
            ]
            for cand in cand_paths:
                if cand in known and cand != relpath and cand not in out:
                    out.append(cand)
                    break
        return out

    for node in _walk_nodes(tree.root_node):
        if node.type == "import_statement":
            for ch in node.children:
                if ch.type in {"dotted_name", "aliased_import"}:
                    name_node = ch.child_by_field_name("name") if ch.type == "aliased_import" else ch
                    if name_node is not None:
                        targets.extend(_try_resolve_dotted(_node_text(name_node, src_bytes).strip()))
        elif node.type == "import_from_statement":
            mod_node = node.child_by_field_name("module_name")
            if mod_node is None:
                continue
            mod_text = _node_text(mod_node, src_bytes).strip()
            imported_names: list[str] = []
            for ch in node.children:
                if ch == mod_node:
                    continue
                if ch.type in {"dotted_name", "identifier"}:
                    imported_names.append(_node_text(ch, src_bytes).strip())
                elif ch.type == "aliased_import":
                    nm = ch.child_by_field_name("name")
                    if nm is not None:
                        imported_names.append(_node_text(nm, src_bytes).strip())

            if mod_text.startswith("."):
                dots = len(mod_text) - len(mod_text.lstrip("."))
                rem = mod_text[dots:].strip()
                base = cur_dir
                for _ in range(max(0, dots - 1)):
                    base = posixpath.dirname(base)
                sub_prefix = posixpath.normpath(posixpath.join(base, rem.replace(".", "/"))) if rem else (base or ".")
                cands: list[str] = []
                if rem:
                    p_clean = "" if sub_prefix == "." else sub_prefix
                    cands.extend([f"{p_clean}.py", f"{p_clean}/__init__.py"])
                for imp_n in imported_names:
                    joined = posixpath.normpath(posixpath.join(sub_prefix, imp_n))
                    if joined != ".":
                        cands.extend([f"{joined}.py", f"{joined}/__init__.py"])
                for c in cands:
                    c_norm = normalize_relpath(c)
                    if c_norm in known and c_norm != relpath:
                        targets.append(c_norm)
            else:
                targets.extend(_try_resolve_dotted(mod_text))
                for imp_n in imported_names:
                    targets.extend(_try_resolve_dotted(f"{mod_text}.{imp_n}"))

    return list(dict.fromkeys(targets))


def _extract_js_ts_imports(tree: Any, src_bytes: bytes, relpath: str, known: set[str]) -> list[str]:
    specifiers: list[str] = []
    for node in _walk_nodes(tree.root_node):
        if node.type in {"import_statement", "export_statement"}:
            src_node = node.child_by_field_name("source")
            if src_node is not None:
                specifiers.append(_strip_quotes(_node_text(src_node, src_bytes)))
    raw_text = src_bytes.decode("utf-8", errors="replace")
    for m in _JS_REQUIRE_RE.finditer(raw_text):
        specifiers.append(m.group(1).strip())

    cur_dir = PurePosixPath(relpath).parent.as_posix() or "."
    exts = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")
    resolved: list[str] = []
    for spec in specifiers:
        if not spec.startswith("."):
            continue
        joined = posixpath.normpath(posixpath.join(cur_dir, spec))
        cands = [joined] + [f"{joined}{e}" for e in exts] + [f"{joined}/index{e}" for e in exts]
        for cand in cands:
            norm_c = normalize_relpath(cand)
            if norm_c in known and norm_c != relpath and norm_c not in resolved:
                resolved.append(norm_c)
                break
    return resolved


def _extract_go_imports(
    tree: Any,
    src_bytes: bytes,
    relpath: str,
    known: set[str],
    go_module: str | None,
) -> list[str]:
    if not go_module:
        return []
    pkg_files: dict[str, list[str]] = defaultdict(list)
    for k in sorted(known):
        if k.endswith(".go"):
            parent = PurePosixPath(k).parent.as_posix()
            pkg_files["" if parent == "." else parent].append(k)

    resolved: list[str] = []
    for node in _walk_nodes(tree.root_node):
        if node.type == "import_spec":
            path_node = node.child_by_field_name("path")
            if path_node is None:
                for ch in node.children:
                    if ch.type in {"interpreted_string_literal", "raw_string_literal"}:
                        path_node = ch
                        break
            if path_node is None:
                continue
            imp = _strip_quotes(_node_text(path_node, src_bytes))
            if imp == go_module:
                sub = ""
            elif imp.startswith(go_module + "/"):
                sub = imp[len(go_module) + 1 :]
            else:
                continue
            for cand in pkg_files.get(sub, []):
                if cand != relpath and cand not in resolved:
                    resolved.append(cand)
    return resolved


def _extract_rust_imports(tree: Any, src_bytes: bytes, relpath: str, known: set[str]) -> list[str]:
    resolved: list[str] = []
    for node in _walk_nodes(tree.root_node):
        if node.type != "use_declaration":
            continue
        txt = _node_text(node, src_bytes)
        for m in re.finditer(r"\bcrate::([A-Za-z0-9_:]+)", txt):
            segs = [s for s in m.group(1).split("::") if s and s != "*"]
            if not segs:
                continue
            cands = [
                f"src/{'/'.join(segs)}.rs",
                f"src/{'/'.join(segs)}/mod.rs",
                f"src/{segs[0]}.rs",
            ]
            for c in cands:
                if c in known and c != relpath and c not in resolved:
                    resolved.append(c)
                    break
    return resolved


def _extract_java_imports(tree: Any, src_bytes: bytes, relpath: str, known: set[str]) -> list[str]:
    resolved: list[str] = []
    for node in _walk_nodes(tree.root_node):
        if node.type != "import_declaration":
            continue
        txt = _node_text(node, src_bytes)
        m = re.search(r"import\s+(?:static\s+)?([A-Za-z0-9_.]+)\s*;", txt)
        if not m:
            continue
        parts = [p for p in m.group(1).split(".") if p and p != "*"]
        if len(parts) < 2:
            continue
        suffix = "/".join(parts) + ".java"
        for k in sorted(known):
            if k != relpath and (k == suffix or k.endswith("/" + suffix)) and k not in resolved:
                resolved.append(k)
    return resolved


def _extract_symbols_and_dups(
    tree: Any,
    src_bytes: bytes,
    lang: str,
    relpath: str,
    spec: Any,
    dup_min_lines: int,
) -> tuple[list[str], list[str], list[tuple[str, tuple[str, int, int, str]]]]:
    symbols: list[str] = []
    exported: list[str] = []
    dup_entries: list[tuple[str, tuple[str, int, int, str]]] = []
    fn_types = _FN_NODE_TYPES.get(lang, frozenset())

    def _first_ident(node: Any) -> str | None:
        name_node = node.child_by_field_name("name")
        if name_node is not None:
            return _node_text(name_node, src_bytes).strip()
        for ch in node.children:
            if ch.type in spec.identifier_node_types:
                return _node_text(ch, src_bytes).strip()
        return None

    for ch in tree.root_node.children:
        if ch.type in spec.top_decl_node_types or ch.type in fn_types:
            nm = _first_ident(ch)
            if nm and nm not in symbols:
                symbols.append(nm)
                if not nm.startswith("_"):
                    exported.append(nm)

    for node in _walk_nodes(tree.root_node):
        if node.type not in fn_types:
            continue
        line_start = int(node.start_point[0]) + 1
        line_end = int(node.end_point[0]) + 1
        span = line_end - line_start + 1
        if span < dup_min_lines:
            continue
        fn_name = _first_ident(node) or f"fn@{line_start}"
        tokens: list[str] = []
        for sub in _walk_nodes(node):
            if sub.type in spec.comment_node_types:
                continue
            if not sub.children:
                if sub.type in spec.identifier_node_types:
                    tokens.append("$ID")
                elif sub.type in spec.string_node_types:
                    tokens.append("$STR")
                elif sub.type in _NUMBER_NODE_TYPES:
                    tokens.append("$NUM")
                else:
                    tokens.append(sub.type)
            else:
                tokens.append(sub.type)
        if len(tokens) < 24:
            continue
        digest = hashlib.sha256(" ".join(tokens).encode("utf-8")).hexdigest()[:16]
        dup_entries.append((digest, (relpath, line_start, line_end, fn_name)))

    return symbols[:60], exported[:40], dup_entries


def _is_shallow_wrapper(
    relpath: str,
    text: str,
    loc: int,
    internal_imports: list[str],
    symbols: list[str],
    cfg: ArchConfig,
) -> bool:
    name = PurePosixPath(relpath).name
    if cfg.allow_barrel_files and name in _BARREL_NAMES:
        return False
    if loc > cfg.shallow_wrapper_max_body_lines or not internal_imports or not symbols:
        return False
    body_lines = []
    for ln in text.splitlines():
        s = ln.strip()
        if not s or s.startswith(("#", "//", "/*", "*", "import ", "from ", '"""', "'''")):
            continue
        body_lines.append(s)
    # Count non-declaration statements
    logic_lines = [
        ln
        for ln in body_lines
        if not ln.startswith(("def ", "async def ", "export function ", "function ", "export const ", "return "))
    ]
    return len(logic_lines) <= 2


def _extract_env_keys(text: str) -> list[str]:
    found: set[str] = set()
    for pat in _ENV_PATTERNS:
        for m in pat.finditer(text):
            found.add(m.group(1))
    return sorted(found)


def _assign_layer(relpath: str, layers: list[ArchLayerRule]) -> str | None:
    for rule in layers:
        if any(match_glob(relpath, g) for g in rule.globs):
            return rule.name
    return None


def _mine_git_co_changes(
    git_dir: Path,
    known: set[str],
    cfg: ArchConfig,
) -> tuple[dict[str, int], list[TemporalCoupling]]:
    if not (git_dir / ".git").exists():
        return {}, []
    proc = subprocess.run(
        ["git", "-C", str(git_dir), "log", f"-n{cfg.co_change_commits}", "--name-only", "--pretty=format:---TA_COMMIT---"],
        cwd=str(git_dir.parent),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        return {}, []

    commits: list[set[str]] = []
    cur: set[str] = set()
    for line in proc.stdout.splitlines():
        s = line.strip()
        if s == "---TA_COMMIT---":
            if cur:
                commits.append(cur)
                cur = set()
            continue
        if not s:
            continue
        norm = normalize_relpath(s)
        if norm in known:
            cur.add(norm)
    if cur:
        commits.append(cur)

    mod_counts: dict[str, int] = defaultdict(int)
    pair_counts: dict[tuple[str, str], int] = defaultdict(int)
    for files in commits:
        for f in files:
            mod_counts[f] += 1
        # Skip huge sweeping commits (e.g., initial import or repo-wide reformat)
        if len(files) < 2 or len(files) > 12:
            continue
        sorted_files = sorted(files)
        for i, a in enumerate(sorted_files):
            pa = PurePosixPath(a).parent.as_posix()
            for b in sorted_files[i + 1 :]:
                pb = PurePosixPath(b).parent.as_posix()
                if pa == pb:
                    continue
                pair_counts[(a, b)] += 1

    couplings: list[TemporalCoupling] = []
    for (a, b), cnt in sorted(pair_counts.items(), key=lambda kv: (-kv[1], kv[0])):
        if cnt < cfg.co_change_min_commits:
            continue
        denom = max(1, min(mod_counts[a], mod_counts[b]))
        ratio = cnt / denom
        if ratio >= cfg.co_change_min_ratio:
            couplings.append(TemporalCoupling(module_a=a, module_b=b, co_changes=cnt, ratio=round(ratio, 3)))
    return dict(mod_counts), couplings


def _collect_html_script_entrypoints(
    html_files: list[tuple[str, Path]],
    known_paths: set[str],
) -> set[str]:
    """Resolve non-external `<script src="...">` targets in HTML templates to known JS/TS module IDs."""
    entrypoints: set[str] = set()
    for html_rel, html_path in html_files:
        text = html_path.read_text(encoding="utf-8", errors="replace")
        html_dir = PurePosixPath(html_rel).parent.as_posix()
        for m in _HTML_SCRIPT_SRC_RE.finditer(text):
            raw = m.group(1).split("?", 1)[0].split("#", 1)[0].strip()
            if not raw or raw.startswith(("http://", "https://", "//", "data:")):
                continue
            cleaned = raw.replace("\\", "/")
            if cleaned.startswith("/"):
                trimmed = cleaned.lstrip("/")
                for k in known_paths:
                    if k == trimmed or k.endswith("/" + trimmed):
                        entrypoints.add(k)
            else:
                joined = posixpath.normpath(posixpath.join(html_dir, cleaned))
                norm = normalize_relpath(joined)
                if norm in known_paths:
                    entrypoints.add(norm)
    return entrypoints


def build_arch_map(
    repo_dir: Path,
    *,
    target: str,
    target_sha: str = "",
    config: ArchConfig | None = None,
    git_source_dir: Path | None = None,
    extra_exclude_globs: list[str] | None = None,
) -> tuple[ArchMap, dict[str, Any]]:
    """Analyze repository architecture using Tree-sitter and read-only git history."""
    cfg = config or ArchConfig()
    excludes = list(cfg.exclude_globs) + list(extra_exclude_globs or [])
    candidate_files: list[tuple[str, str, Path]] = []
    html_files: list[tuple[str, Path]] = []

    for p in sorted(repo_dir.rglob("*")):
        if not p.is_file():
            continue
        rel = normalize_relpath(str(p.relative_to(repo_dir)))
        if any(match_glob(rel, g) for g in excludes):
            continue
        if cfg.include_globs and not any(match_glob(rel, g) for g in cfg.include_globs):
            continue
        if p.suffix.lower() in _HTML_TEMPLATE_EXTS:
            html_files.append((rel, p))
            continue
        lang = detect_code_language(rel)
        if lang is None:
            continue
        candidate_files.append((rel, lang, p))

    known_paths = {rel for rel, _lang, _p in candidate_files}
    html_entrypoints = _collect_html_script_entrypoints(html_files, known_paths)
    go_module = _read_go_module_name(repo_dir)
    layer_by_name = {layer.name: layer for layer in cfg.layers}

    nodes: list[ArchModuleNode] = []
    adj: dict[str, set[str]] = {rel: set() for rel in known_paths}
    dup_buckets: dict[str, list[tuple[str, int, int, str]]] = defaultdict(list)
    env_to_modules: dict[str, list[str]] = defaultdict(list)
    texts_by_rel: dict[str, str] = {}
    unparsed_files: list[str] = []

    for rel, lang, fpath in candidate_files:
        raw_bytes = fpath.read_bytes()
        text = raw_bytes.decode("utf-8", errors="replace")
        texts_by_rel[rel] = text
        loc = len(text.splitlines())
        spec = get_language_spec(lang)
        tree = spec.parse_tree(raw_bytes) if spec is not None else None
        if tree is None:
            unparsed_files.append(rel)
            nodes.append(
                ArchModuleNode(
                    id=rel,
                    language=lang,
                    layer=_assign_layer(rel, cfg.layers),
                    loc=loc,
                )
            )
            continue

        if lang == "python":
            imports = _extract_python_imports(tree, raw_bytes, rel, known_paths)
        elif lang in {"javascript", "typescript"}:
            imports = _extract_js_ts_imports(tree, raw_bytes, rel, known_paths)
        elif lang == "go":
            imports = _extract_go_imports(tree, raw_bytes, rel, known_paths, go_module)
        elif lang == "rust":
            imports = _extract_rust_imports(tree, raw_bytes, rel, known_paths)
        elif lang == "java":
            imports = _extract_java_imports(tree, raw_bytes, rel, known_paths)
        else:
            imports = []

        for imp in imports:
            if imp != rel:
                adj[rel].add(imp)

        symbols, exported, dup_entries = _extract_symbols_and_dups(
            tree,
            raw_bytes,
            lang,
            rel,
            spec,
            cfg.duplicate_min_lines,
        )
        for digest, entry in dup_entries:
            dup_buckets[digest].append(entry)

        env_keys = _extract_env_keys(text)
        for key in env_keys:
            env_to_modules[key].append(rel)

        shallow = _is_shallow_wrapper(rel, text, loc, imports, symbols, cfg)
        nodes.append(
            ArchModuleNode(
                id=rel,
                language=lang,
                layer=_assign_layer(rel, cfg.layers),
                loc=loc,
                symbols=symbols,
                exported_symbols=exported,
                imports=sorted(adj[rel]),
                env_keys=env_keys,
                is_shallow_wrapper=shallow,
            )
        )

    fan_in: dict[str, int] = defaultdict(int)
    for src, targets in adj.items():
        for dst in targets:
            fan_in[dst] += 1

    git_dir = git_source_dir if (git_source_dir is not None and (git_source_dir / ".git").exists()) else repo_dir
    churn_counts, temporal_couplings = _mine_git_co_changes(git_dir, known_paths, cfg)

    node_by_id = {n.id: n for n in nodes}
    for n in nodes:
        n.fan_in = fan_in.get(n.id, 0)
        n.fan_out = len(adj.get(n.id, ()))
        n.churn_commits = churn_counts.get(n.id, 0)

    sccs = tarjan_sccs(list(known_paths), adj)
    scc_index_by_mod: dict[str, int] = {}
    for idx, comp in enumerate(sccs):
        for m in comp:
            scc_index_by_mod[m] = idx

    edges: list[ArchDependencyEdge] = []
    layer_violations: list[ArchDependencyEdge] = []
    for src in sorted(adj):
        src_layer = node_by_id[src].layer
        for dst in sorted(adj[src]):
            dst_layer = node_by_id[dst].layer
            in_cyc = (
                src in scc_index_by_mod
                and dst in scc_index_by_mod
                and scc_index_by_mod[src] == scc_index_by_mod[dst]
            )
            violation: str | None = None
            if src_layer and dst_layer and src_layer != dst_layer:
                rule = layer_by_name.get(src_layer)
                if rule is not None:
                    if dst_layer in rule.forbid_imports_from:
                        violation = f"{src_layer} forbids imports from {dst_layer}"
                    elif rule.allow_imports_from is not None and dst_layer not in rule.allow_imports_from:
                        violation = f"{src_layer} imports {dst_layer} outside allow_imports_from"
            edge = ArchDependencyEdge(
                from_module=src,
                to_module=dst,
                kind="import",
                weight=1,
                in_cycle=in_cyc,
                layer_violation=violation,
            )
            edges.append(edge)
            if violation:
                layer_violations.append(edge)

    for tc in temporal_couplings:
        edges.append(
            ArchDependencyEdge(
                from_module=tc.module_a,
                to_module=tc.module_b,
                kind="co_change",
                weight=tc.co_changes,
                ratio=tc.ratio,
            )
        )

    dup_clusters = [
        DuplicateCluster(digest=dig, locations=sorted(locs))
        for dig, locs in sorted(dup_buckets.items())
        if len(locs) >= 2 and len({loc[0] for loc in locs}) >= 1
    ]

    ssot_drifts: list[dict[str, Any]] = []
    for env_key, mods in sorted(env_to_modules.items()):
        uniq_mods = sorted(set(mods))
        if len(uniq_mods) >= 3:
            # Skip if a declared canonical_owner covers all or defines ownership separately
            ssot_drifts.append({"kind": "env_key", "key": env_key, "modules": uniq_mods})

    for owner_rule in cfg.canonical_owners:
        for pat in owner_rule.symbol_patterns:
            pat_re = re.compile(re.escape(pat), re.IGNORECASE)
            non_owners = [
                n.id
                for n in nodes
                if not any(match_glob(n.id, g) for g in owner_rule.owner_globs)
                and any(pat_re.search(sym) for sym in n.symbols)
            ]
            if non_owners:
                ssot_drifts.append(
                    {
                        "kind": "canonical_owner",
                        "concept": owner_rule.concept,
                        "pattern": pat,
                        "modules": sorted(set(non_owners)),
                    }
                )

    god_modules = [
        n.id
        for n in nodes
        if n.loc > cfg.max_module_loc and (n.fan_out > cfg.max_fan_out or len(n.symbols) >= 25)
    ]
    dead_modules: list[str] = []
    if len(nodes) >= 3:
        for n in nodes:
            fname = PurePosixPath(n.id).name
            if n.fan_in > 0:
                continue
            if cfg.allow_barrel_files and fname in _BARREL_NAMES:
                continue
            if fname in _ENTRYPOINT_NAMES or n.id in html_entrypoints or _ENTRYPOINT_TEXT_RE.search(texts_by_rel.get(n.id, "")):
                continue
            dead_modules.append(n.id)

    shallow_modules = [n.id for n in nodes if n.is_shallow_wrapper]
    internal_edges_count = sum(1 for e in edges if e.kind == "import")

    fr_matrix = build_fr_design_matrix(
        nodes,
        adj,
        [(tc.module_a, tc.module_b) for tc in temporal_couplings],
        cfg,
    )
    fr_count = len(fr_matrix.declared_order) if fr_matrix is not None else 0
    fr_coupled_groups = len(fr_matrix.coupled_groups) if fr_matrix is not None else 0
    fr_upper_violations = (
        (
            fr_matrix.declared_upper_violations
            if cfg.fr_enforce_declared_order
            else fr_matrix.reordered_upper_violations
        )
        if fr_matrix is not None
        else 0
    )
    fr_unmapped = len(fr_matrix.unmapped_frs) if fr_matrix is not None else 0

    entropy = (
        len(sccs) * 10
        + len(layer_violations) * 8
        + len(dup_clusters) * 5
        + len(ssot_drifts) * 5
        + len(temporal_couplings) * 4
        + len(god_modules) * 4
        + len(dead_modules) * 3
        + len(shallow_modules) * 2
        + fr_coupled_groups * 10
        + fr_upper_violations * 6
        + fr_unmapped * 4
    )
    metrics = ArchMetrics(
        total_modules=len(nodes),
        total_internal_edges=internal_edges_count,
        cycle_count=len(sccs),
        layer_violations=len(layer_violations),
        duplicate_clusters=len(dup_clusters),
        temporal_couplings=len(temporal_couplings),
        shallow_modules=len(shallow_modules),
        god_modules=len(god_modules),
        dead_modules=len(dead_modules),
        ssot_drifts=len(ssot_drifts),
        fr_count=fr_count,
        fr_coupled_groups=fr_coupled_groups,
        fr_upper_violations=fr_upper_violations,
        fr_unmapped=fr_unmapped,
        entropy_score=entropy,
    )
    arch_map = ArchMap(
        target=target,
        target_sha=target_sha,
        version=1,
        modules=sorted(nodes, key=lambda n: n.id),
        edges=edges,
        cycles=sccs,
        fr_matrix=fr_matrix,
        metrics=metrics,
    )
    meta: dict[str, Any] = {
        "duplicate_clusters": dup_clusters,
        "temporal_couplings": temporal_couplings,
        "ssot_drifts": ssot_drifts,
        "god_modules": god_modules,
        "dead_modules": dead_modules,
        "shallow_modules": shallow_modules,
        "unparsed_files": unparsed_files,
    }
    return arch_map, meta


def render_arch_map_mermaid(arch_map: ArchMap, *, max_nodes: int = 40) -> str:
    """Render deterministic Mermaid `flowchart LR` for `ArchMap` import edges."""
    if not arch_map.modules:
        return "flowchart LR\n    empty[\"No source modules discovered\"]"

    ordered = sorted(arch_map.modules, key=lambda m: (-(m.fan_in + m.fan_out), m.id))[:max_nodes]
    kept = {m.id for m in ordered}
    alias = {m.id: f"m{i}" for i, m in enumerate(ordered, start=1)}

    lines = ["flowchart LR"]
    for m in ordered:
        lbl = f"{m.id}\\n({m.loc}L, in={m.fan_in}, out={m.fan_out})"
        lines.append(f'    {alias[m.id]}["{lbl}"]')

    for edge in arch_map.edges:
        if edge.kind != "import":
            continue
        if edge.from_module not in kept or edge.to_module not in kept:
            continue
        src_a = alias[edge.from_module]
        dst_a = alias[edge.to_module]
        if edge.layer_violation:
            lines.append(f"    {src_a} -. violation .-> {dst_a}")
        elif edge.in_cycle:
            lines.append(f"    {src_a} ==>|cycle| {dst_a}")
        else:
            lines.append(f"    {src_a} --> {dst_a}")
    return "\n".join(lines)
