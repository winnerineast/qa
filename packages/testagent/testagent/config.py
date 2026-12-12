"""Strict TOML configuration loaders (no silent fallbacks or unknown keys)."""

from __future__ import annotations

import json
import re
import shutil
import tomllib
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from testagent.contracts import (
    CommandsConfig,
    FilesConfig,
    ModelEndpoint,
    ModelsFileConfig,
    TargetProfile,
    UiConfig,
    UiWaitUntil,
)
from testagent.paths import get_default_matrix_path, get_models_config_path, get_profile_path

_REQ_PY_UI_LINE_RE = re.compile(
    r"^\s*(streamlit|gradio)(?:\s*\[[^\]]*\])?(?:\s*(?:==|>=|<=|~=|!=|>|<|@|;|$))",
    re.IGNORECASE,
)
_TOML_BARE_KEY_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_UVICORN_RE = re.compile(r"^\s*(?:import\s+uvicorn\b|from\s+uvicorn\b)|\buvicorn\.run\(", re.MULTILINE)
_STREAMLIT_IMPORT_RE = re.compile(r"^\s*(?:import\s+streamlit|from\s+streamlit\b)", re.MULTILINE)
_GRADIO_IMPORT_RE = re.compile(r"^\s*(?:import\s+gradio|from\s+gradio\b)", re.MULTILINE)
_PY_UI_ENTRY_RANK = {
    "streamlit_app.py": 0,
    "app.py": 1,
    "main.py": 2,
    "server.py": 3,
    "web.py": 4,
    "ui.py": 5,
    "dashboard.py": 6,
    "home.py": 7,
    "index.py": 8,
}
_PY_UI_SKIP_BASENAMES = frozenset({"__init__.py", "setup.py", "conftest.py", "__main__.py"})
_PY_UI_HELPER_DIRS = frozenset({"pages", "components", "utils", "helpers", "models", "services", "schemas"})
_PY_UI_HELPER_STEMS = frozenset(
    {"helpers", "utils", "components", "models", "services", "schemas", "common", "constants", "types"}
)
_PY_UI_ENTRY_CONTENT_HINTS = ("st.set_page_config(", "gr.Blocks(", "gr.Interface(", ".launch(", "if __name__ ==")


def _is_test_relpath(rel_path: str) -> bool:
    parts = [p.lower() for p in rel_path.replace("\\", "/").split("/") if p]
    if any(p in {"tests", "test", "__tests__"} for p in parts[:-1]):
        return True
    name = parts[-1] if parts else ""
    return name.startswith("test_") or name.endswith("_test.py")


def is_requirements_manifest(rel_path: str) -> bool:
    """Return True for root or nested non-test pyproject.toml / requirements*.txt files."""
    norm = rel_path.replace("\\", "/")
    if norm.count("/") > 2 or _is_test_relpath(norm):
        return False
    name = Path(norm).name.lower()
    return name == "pyproject.toml" or (name.startswith("requirements") and name.endswith(".txt"))


def _extend_mapping_list_strs(dest: list[str], mapping: Any) -> None:
    if not isinstance(mapping, dict):
        return
    for group_deps in mapping.values():
        if isinstance(group_deps, list):
            dest.extend(str(item) for item in group_deps if isinstance(item, str))


def _extract_pyproject_deps(data: dict[str, Any]) -> list[str]:
    deps: list[str] = []
    project = data.get("project")
    if isinstance(project, dict):
        raw_deps = project.get("dependencies")
        if isinstance(raw_deps, list):
            deps.extend(str(item) for item in raw_deps if isinstance(item, str))
        _extend_mapping_list_strs(deps, project.get("optional-dependencies"))

    tool = data.get("tool")
    poetry = tool.get("poetry") if isinstance(tool, dict) else None
    if not isinstance(poetry, dict):
        return deps
    p_deps = poetry.get("dependencies")
    if isinstance(p_deps, dict):
        deps.extend(str(k) for k in p_deps)
    p_groups = poetry.get("group")
    if isinstance(p_groups, dict):
        for grp in p_groups.values():
            grp_deps = grp.get("dependencies") if isinstance(grp, dict) else None
            if isinstance(grp_deps, dict):
                deps.extend(str(k) for k in grp_deps)
    return deps


def has_python_ui_dependency(filename: str, text: str) -> bool:
    """Return True iff `pyproject.toml` or `requirements*.txt` declares streamlit or gradio."""
    if not text:
        return False
    if Path(filename).name.lower() == "pyproject.toml":
        try:
            loaded = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            return False
        if not isinstance(loaded, dict):
            return False
        return any(_REQ_PY_UI_LINE_RE.match(dep) for dep in _extract_pyproject_deps(loaded))
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if line and _REQ_PY_UI_LINE_RE.match(line):
            return True
    return False


def load_toml(path: Path) -> dict[str, Any]:
    """Load a UTF-8 TOML file or raise FileNotFoundError / TOMLDecodeError."""
    with path.open("rb") as fh:
        data = tomllib.load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"Expected TOML table at root of {path}")
    return data


def load_models_config(path: Path | None = None) -> list[ModelEndpoint]:
    """Load and validate endpoint definitions from models.toml."""
    target_path = path or get_models_config_path()
    raw = load_toml(target_path)
    parsed = ModelsFileConfig.model_validate(raw)
    seen: set[str] = set()
    for ep in parsed.endpoint:
        if ep.id in seen:
            raise ValueError(f"Duplicate endpoint id '{ep.id}' in {target_path}")
        seen.add(ep.id)
    for ep in parsed.endpoint:
        for b_id in ep.backups:
            if b_id not in seen:
                raise ValueError(f"Endpoint '{ep.id}' references unknown backup '{b_id}'")
    return parsed.endpoint


def load_target_profile(name_or_path: str | Path) -> TargetProfile:
    """Load and validate a target project profile TOML."""
    target_path = get_profile_path(name_or_path)
    raw = load_toml(target_path)
    return TargetProfile.model_validate(raw)


def load_matrix_toml(path: Path | None = None) -> dict[str, Any]:
    """Load raw permission_matrix.toml data."""
    return load_toml(path or get_default_matrix_path())


def derive_target_name(repo_path: Path) -> str:
    """Derive a stable target identifier from a repository directory name."""
    clean = re.sub(r"[^a-z0-9_-]+", "_", repo_path.resolve().name.lower()).strip("_")
    return clean or "target"


def detect_repo_profile(
    repo: Path,
    *,
    name: str | None = None,
    ref: str | None = None,
) -> tuple[TargetProfile, str]:
    """Infer a TargetProfile read-only from git tree metadata at `ref`."""
    from testagent.repo_reader import BatchGitReader, ls_files

    repo_res = repo.resolve()
    eff_ref = ref or "HEAD"
    tracked = ls_files(repo_res, rev=eff_ref)
    tracked_set = set(tracked)
    raw_name = (name or repo_res.name).lower()
    target_name = re.sub(r"[^a-z0-9_-]+", "_", raw_name).strip("_") or "target"

    cmds = CommandsConfig(full_suite=[], targeted=[])
    stack = "generic"

    if "go.mod" in tracked_set:
        stack = "go"
        cmds = CommandsConfig(
            lint_diagnostics=["go", "vet", "./..."],
            syntax_check=["go", "build", "./..."],
            full_suite=["go", "test", "-json", "./..."],
            targeted=["go", "test", "-json", "-count=1", "-run", "^{test_name}$", "{pkg}"],
        )
    elif "Cargo.toml" in tracked_set:
        stack = "rust"
        cmds = CommandsConfig(
            lint_diagnostics=["cargo", "clippy", "--all-targets", "--message-format=short"],
            syntax_check=["cargo", "check", "--all-targets"],
            full_suite=["cargo", "test"],
            targeted=["cargo", "test", "{test_name}"],
        )
    elif (
        any(m in tracked_set for m in ("pyproject.toml", "pytest.ini", "setup.py", "requirements.txt"))
        or any(p.endswith(".py") for p in tracked)
    ):
        stack = "python"
        lint_sarif = ["ruff", "check", "--output-format=sarif", "."] if shutil.which("ruff") else []
        cmds = CommandsConfig(
            lint_sarif=lint_sarif,
            full_suite=["pytest", "-q", "--junitxml={junit_out}"],
            targeted=["pytest", "-q", "{test_file}"],
        )
    elif "package.json" in tracked_set:
        pkg_data: dict[str, Any] = {}
        with BatchGitReader(repo_res, rev=eff_ref) as reader:
            raw_pkg = reader.read_text("package.json")
        if raw_pkg:
            try:
                loaded_pkg = json.loads(raw_pkg)
                if isinstance(loaded_pkg, dict):
                    pkg_data = loaded_pkg
            except json.JSONDecodeError:
                pkg_data = {}
        deps: set[str] = set()
        for sec in ("dependencies", "devDependencies", "peerDependencies"):
            sec_val = pkg_data.get(sec)
            if isinstance(sec_val, dict):
                deps.update(str(k) for k in sec_val.keys())
        has_ts = "tsconfig.json" in tracked_set or "typescript" in deps
        stack = "typescript" if has_ts else "javascript"
        syntax_check = ["npx", "--no-install", "tsc", "--noEmit"] if has_ts else []
        has_eslint = "eslint" in deps or any(
            p.startswith(".eslintrc") or p.startswith("eslint.config.") for p in tracked_set
        )
        lint_diagnostics = ["npx", "--no-install", "eslint", "--format", "unix", "."] if has_eslint else []
        if "vitest" in deps:
            full_suite = ["npx", "--no-install", "vitest", "run", "--reporter=junit", "--outputFile={junit_out}"]
            targeted = ["npx", "--no-install", "vitest", "run", "{test_file}"]
        elif "jest" in deps:
            full_suite = ["npx", "--no-install", "jest", "--ci"]
            targeted = ["npx", "--no-install", "jest", "{test_file}"]
        else:
            full_suite = ["node", "--test"]
            targeted = ["node", "--test", "{test_file}"]
        cmds = CommandsConfig(
            lint_diagnostics=lint_diagnostics,
            syntax_check=syntax_check,
            full_suite=full_suite,
            targeted=targeted,
        )
    elif "pom.xml" in tracked_set:
        stack = "java"
        cmds = CommandsConfig(
            full_suite=["mvn", "-B", "test"],
            targeted=["mvn", "-B", "-Dtest={test_name}", "test"],
        )
    elif "build.gradle" in tracked_set or "build.gradle.kts" in tracked_set:
        stack = "java"
        cmds = CommandsConfig(
            full_suite=["gradle", "test"],
            targeted=["gradle", "test", "--tests", "{test_name}"],
        )

    ui_cfg = _detect_ui_config(repo_res, rev=eff_ref, tracked_set=tracked_set, stack=stack)
    profile = TargetProfile(
        name=target_name,
        repo=repo_res.as_posix(),
        convention="generic",
        default_ref=ref,
        redaction_terms_ref=f"file:%LOCALAPPDATA%/testagent/{target_name}/redaction_terms.txt",
        commands=cmds,
        files=FilesConfig(secret_file=["**/*.key", "**/*.token", "**/.env*", "**/*.pem"]),
        ui=ui_cfg,
    )
    return profile, stack


def _build_python_web_ui_config(
    *,
    module_stem: str,
    framework: str,
    src: str,
    heavy_or_streaming: bool,
) -> UiConfig:
    has_login = '"/login"' in src or "'/login'" in src
    ready_url = "/login" if has_login else "/"
    routes = ["/login", "/"] if has_login else ["/"]
    warmup_routes = ["/"] if (heavy_or_streaming and ready_url != "/") else []
    wait_until: UiWaitUntil = "domcontentloaded" if heavy_or_streaming else "networkidle"
    nav_timeout = 20000 if heavy_or_streaming else 15000
    if framework == "flask":
        cmd = ["python", "-m", "flask", "--app", module_stem, "run", "--host", "127.0.0.1", "--port", "{port}"]
    else:
        cmd = ["python", "-m", "uvicorn", f"{module_stem}:app", "--host", "127.0.0.1", "--port", "{port}"]
    return UiConfig(
        start_cmd=cmd,
        ready_url=ready_url,
        navigation_timeout_ms=nav_timeout,
        wait_until=wait_until,
        warmup_routes=warmup_routes,
        routes=routes,
    )


def _is_helper_ui_module(rel: str) -> bool:
    parts = [p.lower() for p in rel.split("/") if p]
    if any(p in _PY_UI_HELPER_DIRS for p in parts[:-1]):
        return True
    stem = Path(rel).stem.lower()
    return stem in _PY_UI_HELPER_STEMS or stem.endswith(("_helpers", "_helper", "_utils", "_components"))


def _iter_python_ui_candidates(tracked: Sequence[str], *, include_all_py: bool) -> list[str]:
    tier1: list[tuple[int, int, str]] = []
    tier2: list[tuple[int, int, str]] = []
    for raw in tracked:
        rel = raw.replace("\\", "/")
        depth = rel.count("/")
        if not rel.endswith(".py") or depth > 2 or _is_test_relpath(rel):
            continue
        name = Path(rel).name
        if rel == "adapters/ui_gateway/server.py":
            tier1.append((-1, -1, rel))
        elif name in _PY_UI_ENTRY_RANK:
            tier1.append((depth, _PY_UI_ENTRY_RANK[name], rel))
        elif include_all_py and name not in _PY_UI_SKIP_BASENAMES:
            tier2.append((1 if _is_helper_ui_module(rel) else 0, depth, rel))
    ordered = [item[2] for item in sorted(tier1)]
    if include_all_py:
        ordered.extend(item[2] for item in sorted(tier2))
    return ordered[:25]


def _match_python_ui_module(mod_file: str, src: str, req_txt: str) -> UiConfig | None:
    stem = mod_file[:-3].replace("/", ".")
    combined = f"{src}\n{req_txt}"
    heavy = any(
        tok in combined
        for tok in ("EventSource", "WebSocket", "text/event-stream", "StreamingResponse", "spacy", "en_core_web")
    )
    if _STREAMLIT_IMPORT_RE.search(src):
        return UiConfig(
            start_cmd=[
                "python",
                "-m",
                "streamlit",
                "run",
                mod_file,
                "--server.address",
                "127.0.0.1",
                "--server.port",
                "{port}",
                "--server.headless",
                "true",
                "--browser.gatherUsageStats",
                "false",
            ],
            ready_url="/_stcore/health",
            navigation_timeout_ms=20000,
            wait_until="domcontentloaded",
            routes=["/"],
        )
    if _GRADIO_IMPORT_RE.search(src) or "gr.Blocks(" in src or "gr.Interface(" in src:
        return UiConfig(
            start_cmd=["python", mod_file],
            ready_url="/",
            navigation_timeout_ms=20000,
            wait_until="domcontentloaded",
            routes=["/"],
            env={"GRADIO_SERVER_NAME": "{host}", "GRADIO_SERVER_PORT": "{port}"},
        )
    if mod_file == "adapters/ui_gateway/server.py" or "FastAPI(" in src or _UVICORN_RE.search(src):
        return _build_python_web_ui_config(module_stem=stem, framework="uvicorn", src=src, heavy_or_streaming=heavy)
    if "Flask(" in src:
        return _build_python_web_ui_config(module_stem=stem, framework="flask", src=src, heavy_or_streaming=heavy)
    return None


def _looks_like_ui_entrypoint(mod_file: str, src: str) -> bool:
    return (
        mod_file == "adapters/ui_gateway/server.py"
        or Path(mod_file).name in _PY_UI_ENTRY_RANK
        or any(hint in src for hint in _PY_UI_ENTRY_CONTENT_HINTS)
    )


def _detect_python_ui_config(repo_res: Path, *, rev: str, tracked_set: set[str]) -> UiConfig:
    from testagent.repo_reader import BatchGitReader

    ordered_tracked = sorted(tracked_set)
    manifest_paths = [p for p in ordered_tracked if is_requirements_manifest(p)][:12]
    req_parts: list[str] = []
    has_py_ui_dep = False
    with BatchGitReader(repo_res, rev=rev) as reader:
        for mp in manifest_paths:
            mp_txt = reader.read_text(mp) or ""
            req_parts.append(mp_txt)
            if has_python_ui_dependency(mp, mp_txt):
                has_py_ui_dep = True
        req_txt = "\n".join(req_parts)
        cand_files = _iter_python_ui_candidates(ordered_tracked, include_all_py=has_py_ui_dep)
        fallback_cfg: UiConfig | None = None
        for mod_file in cand_files:
            src = reader.read_text(mod_file) or ""
            detected = _match_python_ui_module(mod_file, src, req_txt)
            if detected is None:
                continue
            if _looks_like_ui_entrypoint(mod_file, src):
                return detected
            if fallback_cfg is None:
                fallback_cfg = detected
    return fallback_cfg or UiConfig()


def _detect_ui_config(repo_res: Path, *, rev: str, tracked_set: set[str], stack: str) -> UiConfig:
    """Read-only web UI framework detection for `[ui]` defaults."""
    from testagent.repo_reader import BatchGitReader

    if "package.json" in tracked_set:
        with BatchGitReader(repo_res, rev=rev) as reader:
            raw_pkg = reader.read_text("package.json")
        if raw_pkg:
            try:
                pkg = json.loads(raw_pkg)
            except json.JSONDecodeError:
                pkg = {}
            deps: set[str] = set()
            if isinstance(pkg, dict):
                for sec in ("dependencies", "devDependencies", "peerDependencies"):
                    val = pkg.get(sec)
                    if isinstance(val, dict):
                        deps.update(str(k) for k in val.keys())
            if "vite" in deps:
                return UiConfig(start_cmd=["npx", "--no-install", "vite", "--host", "127.0.0.1", "--port", "{port}"], ready_url="/")
            if "next" in deps:
                return UiConfig(start_cmd=["npx", "--no-install", "next", "dev", "-H", "127.0.0.1", "-p", "{port}"], ready_url="/")

    if stack == "python":
        return _detect_python_ui_config(repo_res, rev=rev, tracked_set=tracked_set)
    return UiConfig()


def render_profile_toml(profile: TargetProfile) -> str:
    """Serialize a TargetProfile to clean UTF-8 TOML with brief guided tuning hints."""
    lines = [
        f"# Auto-generated TestAgent Target Profile: {profile.name}",
        f"name = {json.dumps(profile.name)}",
        f"repo = {json.dumps(Path(profile.repo).as_posix())}",
        f"convention = {json.dumps(profile.convention)}",
    ]
    if profile.default_ref is not None:
        lines.append(f"default_ref = {json.dumps(profile.default_ref)}")
    lines.append(f"presidio_model = {json.dumps(profile.presidio_model)}")
    if profile.redaction_terms_ref is not None:
        lines.append(f"redaction_terms_ref = {json.dumps(profile.redaction_terms_ref)}")

    lines.extend(["", "[commands]"])
    for key in ("full_suite", "targeted", "guardrails", "ui_check", "lint_sarif", "lint_diagnostics", "syntax_check"):
        val = getattr(profile.commands, key)
        if val or key in ("full_suite", "targeted"):
            lines.append(f"{key} = {json.dumps(list(val))}")

    lines.extend(["", "[files]"])
    for key in ("secret_file", "client_data", "public_oss", "ignore_review"):
        val = getattr(profile.files, key)
        if val:
            lines.append(f"{key} = {json.dumps(list(val))}")

    if profile.ui.start_cmd or profile.ui.base_url:
        lines.extend(["", "[ui]"])
        if profile.ui.start_cmd:
            lines.append(f"start_cmd = {json.dumps(list(profile.ui.start_cmd))}")
        if profile.ui.base_url:
            lines.append(f"base_url = {json.dumps(profile.ui.base_url)}")
        lines.append(f"ready_url = {json.dumps(profile.ui.ready_url)}")
        lines.append(f"ready_timeout_s = {profile.ui.ready_timeout_s}")
        if profile.ui.navigation_timeout_ms != 15000:
            lines.append(f"navigation_timeout_ms = {profile.ui.navigation_timeout_ms}")
        if profile.ui.wait_until != "networkidle":
            lines.append(f"wait_until = {json.dumps(profile.ui.wait_until)}")
        if profile.ui.warmup_routes:
            lines.append(f"warmup_routes = {json.dumps(list(profile.ui.warmup_routes))}")
        lines.append(f"routes = {json.dumps(list(profile.ui.routes))}")
        lines.append(f"max_crawl_states = {profile.ui.max_crawl_states}")
        lines.extend(
            [
                "# Optional UI checks (uncomment to enable):",
                '# wait_until = "domcontentloaded"  # recommended for SSE/streaming SPAs',
                "# check_security_headers = true",
                "# chaos_fault_api = true",
                '# mask_selectors = [".timestamp"]',
                "# [[ui.auth_roles]]  # sandbox test account for RBAC & post-login audit",
                "# [[ui.api_contracts]]  # zero-content required_keys / forbidden_keys",
            ]
        )
        if profile.ui.env:
            lines.extend(["", "[ui.env]"])
            for env_k, env_v in sorted(profile.ui.env.items()):
                toml_k = env_k if _TOML_BARE_KEY_RE.fullmatch(env_k) else json.dumps(env_k)
                lines.append(f"{toml_k} = {json.dumps(str(env_v))}")

    lines.extend(
        [
            "",
            "# [arch]  # Architecture governance & entropy thresholds (or use <repo>/testagent.arch.toml):",
            "# max_cycles = 0",
            "# entropy_budget_delta = 0",
            "# [[arch.layers]]",
            '# name = "domain"',
            '# globs = ["domain/**"]',
            '# allow_imports_from = []',
            "# [[arch.canonical_owners]]",
            '# concept = "config"',
            '# owner_globs = ["config/**"]',
            "",
        ]
    )
    return "\n".join(lines)
