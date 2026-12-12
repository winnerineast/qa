"""Setup, adaptive smart check, doctor, plugin installation, and matrix CLI commands."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import keyring

from testagent.config import detect_repo_profile, load_models_config, render_profile_toml
from testagent.contracts import ModelEndpoint, TargetProfile, Tier
from testagent.gateway.drivers import list_tags
from testagent.paths import (
    get_default_models_example_path,
    get_models_config_path,
    get_target_dir,
    get_vault_db_path,
    resolve_file_ref,
)
from testagent.privacy import DeniedFile, FilterPipeline, MatrixValidationError, PermissionMatrix, TokenVault
from testagent.privacy.filters.presidio_filter import get_presidio_analyzer
from testagent.repo_reader import BatchGitReader, build_project_symbols_from_repo, ls_files, resolve_ref
from testagent.smart import run_project_plan, run_smart_check


def _load_matrix_and_profile(
    target: str | None,
    *,
    load_profile: Callable[[str], TargetProfile],
) -> tuple[PermissionMatrix, TargetProfile | None]:
    if target:
        prof = load_profile(target)
        matrix = PermissionMatrix.load(overrides=prof.matrix_overrides)
        return matrix, prof
    return PermissionMatrix.load(), None


def _cmd_init(args: argparse.Namespace, *, load_profile: Callable[[str], TargetProfile]) -> int:
    if args.repo:
        repo_path = Path(args.repo)
        if not repo_path.exists():
            print(f"Repository path does not exist: {repo_path}", file=sys.stderr)
            return 2
        try:
            resolve_ref(repo_path, args.ref or "HEAD")
        except subprocess.CalledProcessError as exc:
            err = (exc.stderr or b"").decode("utf-8", errors="replace").strip()
            print(f"Invalid git repo or ref '{args.ref or 'HEAD'}': {err}", file=sys.stderr)
            return 2
        prof, stack = detect_repo_profile(repo_path, name=args.target, ref=args.ref)
        tdir = get_target_dir(prof.name)
        tdir.mkdir(parents=True, exist_ok=True)
        prof_path = tdir / "profile.toml"
        prof_path.write_text(render_profile_toml(prof), encoding="utf-8")
        print(f"Detected stack '{stack}' -> wrote profile: {prof_path}")
    else:
        if not args.target:
            print("init requires either --target or --repo", file=sys.stderr)
            return 2
        prof = load_profile(args.target)
        tdir = get_target_dir(prof.name)
        tdir.mkdir(parents=True, exist_ok=True)

    if prof.redaction_terms_ref:
        wl_path = resolve_file_ref(prof.redaction_terms_ref)
        wl_path.parent.mkdir(parents=True, exist_ok=True)
        if not wl_path.exists():
            wl_path.write_text(
                "# Add one sensitive client, project, or business term per line.\n",
                encoding="utf-8",
            )
            print(f"Created wordlist placeholder: {wl_path}")
        else:
            print(f"Wordlist already exists: {wl_path}")

    models_path = get_models_config_path()
    models_path.parent.mkdir(parents=True, exist_ok=True)
    example_models = get_default_models_example_path()
    if not models_path.exists():
        shutil.copyfile(example_models, models_path)
        print(f"Created models config: {models_path}")
    else:
        print(f"Models config already exists: {models_path}")
    return 0


def _cmd_matrix_show(args: argparse.Namespace, *, load_profile: Callable[[str], TargetProfile]) -> int:
    matrix, _ = _load_matrix_and_profile(args.target, load_profile=load_profile)
    tiers = [Tier.T0_LOCAL, Tier.T1_TRUSTED_HOST, Tier.T2_ENTERPRISE, Tier.T3_PUBLIC]
    header = f"{'Category':<22} {'Scope':<6} " + " ".join(f"{t.name:<16}" for t in tiers)
    print(f"Matrix v{matrix.version} (hash={matrix.matrix_hash})")
    print(header)
    print("-" * len(header))
    for cat_name, entry in matrix.categories.items():
        cells = []
        for t in tiers:
            lvl = matrix.level(cat_name, t)
            mark = "*" if matrix.is_overridden(cat_name, t) else ""
            cells.append(f"{lvl + mark:<16}")
        print(f"{cat_name:<22} {entry.scope:<6} " + " ".join(cells))
    return 0


def _cmd_matrix_validate(args: argparse.Namespace, *, load_profile: Callable[[str], TargetProfile]) -> int:
    try:
        matrix, _ = _load_matrix_and_profile(args.target, load_profile=load_profile)
    except MatrixValidationError as exc:
        print(f"INVALID: {exc}", file=sys.stderr)
        return 1
    print(f"VALID: matrix v{matrix.version} hash={matrix.matrix_hash}")
    return 0


def _resolve_endpoint(endpoint_id: str) -> ModelEndpoint:
    models_path = get_models_config_path()
    if not models_path.exists():
        models_path = get_default_models_example_path()
    for ep in load_models_config(models_path):
        if ep.id == endpoint_id:
            return ep
    raise SystemExit(f"Unknown endpoint id: '{endpoint_id}'")


def _cmd_matrix_explain(args: argparse.Namespace, *, load_profile: Callable[[str], TargetProfile]) -> int:
    prof = load_profile(args.target)
    matrix = PermissionMatrix.load(overrides=prof.matrix_overrides)
    ep = _resolve_endpoint(args.endpoint)
    repo = Path(prof.repo)
    rev = prof.default_ref or "HEAD"

    t0 = time.perf_counter()
    syms = build_project_symbols_from_repo(repo, prof, rev=rev)
    with TokenVault(prof.name, db_path=get_vault_db_path(prof.name)) as vault:
        pipe = FilterPipeline(matrix=matrix, vault=vault, profile=prof, project_symbols=syms)

        if args.file:
            with BatchGitReader(repo, rev=rev) as reader:
                content = reader.read_text(args.file)
            if content is None:
                print(f"File not found or binary at {rev}: {args.file}", file=sys.stderr)
                return 1
            outcome = pipe.prepare_file(args.file, content, ep.tier, endpoint_id=ep.id)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            print(f"Endpoint: {ep.id} ({ep.tier.name}) | File: {args.file} | Elapsed: {elapsed_ms:.1f} ms")
            if isinstance(outcome, DeniedFile):
                print(f"Decision: DENIED ({outcome.reason}) — {outcome.detail}")
                return 0
            print(
                f"Decision: SENT | category={outcome.category} language={outcome.language} "
                f"redacted_path={outcome.redacted_relpath}"
            )
            print(f"Detected by filter: {outcome.detected_by_filter}")
            print(f"Skipped filters: {outcome.skipped_filters}")
            print(f"Spans replaced by category: {outcome.spans_by_category}")
            if pipe.wordlist_notice:
                print(f"Notice: {pipe.wordlist_notice}")
            if args.show_output:
                print("--- FILTERED OUTPUT (LOCAL ONLY) ---")
                print(outcome.text)
            return 0

        tracked = ls_files(repo, rev=rev)
        total = 0
        sent = 0
        denied = 0
        py_total = 0
        py_denied = 0
        denied_reasons: dict[str, int] = {}
        by_language: dict[str, dict[str, int]] = {}
        spans_total: dict[str, int] = {}

        with BatchGitReader(repo, rev=rev) as reader:
            for rel in tracked:
                total += 1
                raw_bytes = reader.read_bytes(rel)
                if raw_bytes is None:
                    denied += 1
                    denied_reasons["missing"] = denied_reasons.get("missing", 0) + 1
                    continue
                try:
                    content = raw_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    denied += 1
                    denied_reasons["binary_file"] = denied_reasons.get("binary_file", 0) + 1
                    continue
                outcome = pipe.prepare_file(rel, content, ep.tier, endpoint_id=ep.id)
                if isinstance(outcome, DeniedFile):
                    denied += 1
                    denied_reasons[outcome.reason] = denied_reasons.get(outcome.reason, 0) + 1
                    if rel.endswith(".py"):
                        py_total += 1
                        py_denied += 1
                    continue
                sent += 1
                if outcome.language == "python":
                    py_total += 1
                lang_bucket = by_language.setdefault(outcome.language, {"sent": 0})
                lang_bucket["sent"] += 1
                for k, v in outcome.spans_by_category.items():
                    spans_total[k] = spans_total.get(k, 0) + v

        elapsed_s = time.perf_counter() - t0
        py_pct = (py_denied / py_total * 100.0) if py_total else 0.0
        print(f"Explain --all | Endpoint: {ep.id} ({ep.tier.name}) | Elapsed: {elapsed_s:.2f}s")
        print(f"Files: total={total}, sent={sent}, denied={denied}")
        print(f"Python denied: {py_denied}/{py_total} ({py_pct:.2f}%)")
        print(f"Denied reasons: {denied_reasons}")
        print(f"Sent by language: {by_language}")
        print(f"Spans replaced by category: {spans_total}")
        if pipe.wordlist_notice:
            print(f"Notice: {pipe.wordlist_notice}")
    return 0


def _cmd_doctor(args: argparse.Namespace, *, load_profile: Callable[[str], TargetProfile]) -> int:
    ok = True
    try:
        matrix, prof = _load_matrix_and_profile(args.target, load_profile=load_profile)
        print(f"[OK] Permission matrix v{matrix.version} (hash={matrix.matrix_hash})")
        spacy_model = prof.presidio_model if prof else "en_core_web_lg"
    except Exception as exc:
        print(f"[FAIL] Permission matrix: {exc}")
        ok = False
        spacy_model = "en_core_web_lg"

    try:
        get_presidio_analyzer(spacy_model)
        print(f"[OK] Presidio + spaCy ({spacy_model})")
    except Exception as exc:
        print(f"[FAIL] Presidio ({spacy_model}): {exc}")
        ok = False

    from testagent.languages import list_language_specs
    from testagent.ui import check_playwright_available

    for spec in list_language_specs():
        if spec.load_language() is not None:
            print(f"[OK] {spec.tree_sitter_module} ({spec.name})")
        elif spec.name in {"python", "javascript"}:
            print(f"[FAIL] {spec.tree_sitter_module} ({spec.name})")
            ok = False
        else:
            print(f"[OPT] {spec.tree_sitter_module} ({spec.name}): optional grammar not installed")

    pw_ok, pw_reason = check_playwright_available()
    print(f"[{'OK' if pw_ok else 'OPT'}] playwright/chromium: {pw_reason}")

    try:
        keyring.set_password("testagent", "doctor-probe", "ok")
        got = keyring.get_password("testagent", "doctor-probe")
        keyring.delete_password("testagent", "doctor-probe")
        if got == "ok":
            print("[OK] OS keyring probe")
        else:
            print("[FAIL] OS keyring probe returned unexpected value")
            ok = False
    except Exception as exc:
        print(f"[FAIL] OS keyring probe: {exc}")
        ok = False

    models_path = get_models_config_path()
    using_example = False
    if not models_path.exists():
        models_path = get_default_models_example_path()
        using_example = True
    endpoints = load_models_config(models_path)
    src_note = " (example fallback)" if using_example else ""
    print(f"Endpoints from {models_path}{src_note}:")

    ollama_checked: dict[str, str] = {}
    for ep in endpoints:
        state = "placeholder" if ep.driver == "gh_models" else ("enabled" if ep.enabled else "disabled")
        print(f"  - {ep.id:<16} {ep.tier.name:<15} {ep.driver:<13} [{state}]")
        if ep.driver == "ollama" and ep.base_url and ep.base_url not in ollama_checked:
            try:
                tags = list_tags(ep.base_url, timeout_s=5.0, endpoint_id=ep.id)
                summary = ", ".join(f"{k} ({v[:12]})" for k, v in sorted(tags.items()))
                ollama_checked[ep.base_url] = f"reachable models=[{summary}]"
            except Exception as exc:
                ollama_checked[ep.base_url] = f"unreachable ({type(exc).__name__}: {exc})"
            print(f"      /api/tags ({ep.base_url}): {ollama_checked[ep.base_url]}")

    for cli_name in ("claude", "codex", "agy"):
        try:
            proc = subprocess.run([cli_name, "--version"], capture_output=True, text=True, timeout=5)
            ver = (
                (proc.stdout or proc.stderr).strip().splitlines()[0]
                if (proc.stdout or proc.stderr).strip()
                else f"rc={proc.returncode}"
            )
            print(f"  - CLI {cli_name:<8}: {ver}")
        except Exception as exc:
            print(f"  - CLI {cli_name:<8}: unavailable ({type(exc).__name__})")

    return 0 if ok else 1


def _cmd_setup(args: argparse.Namespace) -> int:
    from testagent.install import run_setup

    rc, output = run_setup(with_ui=bool(args.with_ui), dry_run=bool(args.dry_run))
    print(output)
    return rc


def _cmd_install_plugin(args: argparse.Namespace) -> int:
    from testagent.install import install_plugin

    agy_dir = Path(args.agy_dir) if args.agy_dir else None
    res = install_plugin(agent=args.agent, agy_plugins_dir=agy_dir, dry_run=bool(args.dry_run))
    print(json.dumps(res, indent=2))
    agy_status = (res.get("agy") or {}).get("status")
    claude_status = (res.get("claude") or {}).get("status")
    if agy_status == "error" or claude_status == "error":
        return 1
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    rc, output = run_smart_check(
        args.repo_or_target,
        mode=args.mode,
        focus=args.focus,
        target_name=args.target,
        fail_on=args.fail_on,
        dry_run=bool(args.dry_run),
        allow_cloud=bool(args.allow_cloud),
        keep_sandbox=bool(args.keep_sandbox),
        rigor=args.rigor,
        traits=args.traits,
        receipt_out=Path(args.receipt_out) if getattr(args, "receipt_out", None) else None,
    )
    print(output)
    return rc


def _cmd_plan(args: argparse.Namespace) -> int:
    rc, payload, card = run_project_plan(
        args.repo_or_target,
        target_name=args.target,
        rigor=args.rigor,
        traits=args.traits,
        confirm=bool(args.confirm),
        mode=args.mode,
        focus=args.focus,
        allow_cloud=bool(args.allow_cloud),
    )
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(card)
    return rc


def register_setup_and_matrix_commands(
    sub: argparse._SubParsersAction[Any],
    *,
    load_profile: Callable[[str], TargetProfile],
) -> None:
    """Register `init`, `plan`, `check`, `doctor`, `setup`, `install-plugin`, and `matrix` CLI commands."""
    p_init = sub.add_parser("init", help="Initialize or auto-detect local TestAgent state for a target")
    p_init.add_argument("--target", default=None)
    p_init.add_argument("--repo", default=None, help="Git repository path for zero-config auto-detection")
    p_init.add_argument("--ref", default=None, help="Default git ref/branch to target instead of HEAD")
    p_init.set_defaults(func=lambda args: _cmd_init(args, load_profile=load_profile))

    p_plan = sub.add_parser(
        "plan",
        help="Run Step-1 project intake triage (Rigor x Traits), show Triage Card, and confirm profile",
    )
    p_plan.add_argument("repo_or_target", nargs="?", default=".", help="Git repo path or existing target name")
    p_plan.add_argument("--target", default=None, help="Optional target profile name")
    p_plan.add_argument("--rigor", default=None, choices=["prototype", "production", "high_risk"])
    p_plan.add_argument("--traits", default=None, help="Comma-separated trait overrides (e.g. +bench,-ui)")
    p_plan.add_argument("--confirm", action="store_true", help="Confirm and persist this triage profile")
    p_plan.add_argument("--mode", default="standard", choices=["quick", "standard", "deep"])
    p_plan.add_argument("--focus", default="all", choices=["all", "code", "ui", "arch"])
    p_plan.add_argument("--allow-cloud", action="store_true")
    p_plan.add_argument("--json", action="store_true", help="Print structured JSON triage plan")
    p_plan.set_defaults(func=_cmd_plan)

    p_chk = sub.add_parser("check", help="One-click zero-config adaptive repository and UI health check")
    p_chk.add_argument("repo_or_target", nargs="?", default=".", help="Git repo path or existing target name")
    p_chk.add_argument("--mode", default="standard", choices=["quick", "standard", "deep"])
    p_chk.add_argument("--focus", default="all", choices=["all", "code", "ui", "arch"], help="Probe focus area")
    p_chk.add_argument("--target", default=None, help="Optional target profile name")
    p_chk.add_argument("--rigor", default=None, choices=["prototype", "production", "high_risk"])
    p_chk.add_argument("--traits", default=None, help="Comma-separated trait overrides (e.g. +bench,-ui)")
    p_chk.add_argument("--fail-on", default=None, choices=["critical", "high", "medium", "low"])
    p_chk.add_argument("--dry-run", action="store_true", help="Print the adaptive execution plan without running probes")
    p_chk.add_argument("--allow-cloud", action="store_true", help="Allow deep mode escalation up to T2_ENTERPRISE")
    p_chk.add_argument("--keep-sandbox", action="store_true")
    p_chk.add_argument("--receipt-out", default=None, help="Optional path to write signed proof-receipt.v1 JSON")
    p_chk.set_defaults(func=_cmd_check)

    p_doc = sub.add_parser("doctor", help="Check matrix, filters, grammars, playwright, keyring, and endpoints")
    p_doc.add_argument("--target", default=None)
    p_doc.set_defaults(func=lambda args: _cmd_doctor(args, load_profile=load_profile))

    p_setup = sub.add_parser("setup", help="Install local spaCy NLP model and optional Playwright Chromium")
    p_setup.add_argument("--with-ui", action="store_true", help="Also ensure Playwright Chromium browser is installed")
    p_setup.add_argument("--dry-run", action="store_true", help="Show planned setup steps without installing")
    p_setup.set_defaults(func=_cmd_setup)

    p_inst = sub.add_parser("install-plugin", help="Install TestAgent plugin and MCP config for Antigravity / Claude Code")
    p_inst.add_argument("--agent", default="all", choices=["agy", "claude", "all"])
    p_inst.add_argument("--agy-dir", default=None, help="Override Antigravity plugins directory")
    p_inst.add_argument("--dry-run", action="store_true")
    p_inst.set_defaults(func=_cmd_install_plugin)

    p_mat = sub.add_parser("matrix", help="Inspect or validate permission matrix")
    mat_sub = p_mat.add_subparsers(dest="matrix_cmd", required=True)

    p_show = mat_sub.add_parser("show", help="Print permission matrix table")
    p_show.add_argument("--target", default=None)
    p_show.set_defaults(func=lambda args: _cmd_matrix_show(args, load_profile=load_profile))

    p_val = mat_sub.add_parser("validate", help="Validate permission matrix")
    p_val.add_argument("--target", default=None)
    p_val.set_defaults(func=lambda args: _cmd_matrix_validate(args, load_profile=load_profile))

    p_exp = mat_sub.add_parser("explain", help="Explain filtering on a file or all tracked files")
    p_exp.add_argument("--target", required=True)
    p_exp.add_argument("--endpoint", required=True)
    grp = p_exp.add_mutually_exclusive_group(required=True)
    grp.add_argument("--file", default=None)
    grp.add_argument("--all", action="store_true")
    p_exp.add_argument("--show-output", action="store_true")
    p_exp.set_defaults(func=lambda args: _cmd_matrix_explain(args, load_profile=load_profile))
