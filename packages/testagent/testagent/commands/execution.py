"""Probe execution, claim verification, review, fix, sandbox GC, and MCP server CLI commands."""

from __future__ import annotations

import argparse
import json
import sys
import time
import uuid
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from testagent.config import load_models_config
from testagent.contracts import Finding, RunRecord, TargetProfile, parse_tier
from testagent.feedback import (
    McpServer,
    compute_ci_gate_exit_code,
    generate_brief_patch,
    run_fix_loop,
    serve_stdio,
    write_report,
    write_sarif_report,
)
from testagent.gateway import BudgetTracker, TieredRouter
from testagent.gateway.ask_bridge import handle_gateway_ask
from testagent.gateway.drivers import AgentCliDriver, GhModelsDriver, OllamaDriver, OpenAICompatDriver
from testagent.paths import (
    get_default_models_example_path,
    get_models_config_path,
    get_target_dir,
    get_vault_db_path,
)
from testagent.privacy import (
    EgressAuditor,
    EgressGuard,
    FilterPipeline,
    PermissionMatrix,
    Rehydrator,
    TokenVault,
)
from testagent.privacy.filters.wordlist import load_wordlist
from testagent.probes import PROBE_REGISTRY, ClaimVerifierProbe, ProbeContext, ProbeOutcome
from testagent.repo_reader import build_project_symbols_from_repo, resolve_ref
from testagent.sandbox import ExecSandbox
from testagent.sandbox import gc as sandbox_gc
from testagent.smart import run_project_plan, run_smart_check
from testagent.store import FindingsStore


def _default_target_sha(prof: TargetProfile, explicit_sha: str | None) -> str:
    if explicit_sha:
        return explicit_sha
    return resolve_ref(Path(prof.repo), prof.default_ref or "HEAD")


def _build_router_and_rehydrator(
    prof: TargetProfile,
    matrix: PermissionMatrix,
    exec_dir: Path,
    vault: TokenVault,
    store: FindingsStore,
    run_id: str,
    target_sha: str,
    *,
    calibrate: bool = False,
) -> tuple[TieredRouter, Rehydrator]:
    models_path = get_models_config_path()
    if not models_path.exists():
        models_path = get_default_models_example_path()
    endpoints = load_models_config(models_path)
    wl_terms, _ = load_wordlist(prof.redaction_terms_ref)
    proj_syms = build_project_symbols_from_repo(Path(prof.repo), prof, rev=target_sha)
    pipe = FilterPipeline(matrix=matrix, vault=vault, profile=prof, project_symbols=proj_syms)
    auditor = EgressAuditor(matrix=matrix, wordlist_terms=wl_terms, presidio_model=prof.presidio_model)

    def _read_sandbox_file(rel: str) -> str:
        return (exec_dir / rel).read_text(encoding="utf-8", errors="replace")

    guard = EgressGuard(
        pipeline=pipe,
        auditor=auditor,
        file_reader=_read_sandbox_file,
        ledger=store,
        run_id=run_id,
    )
    budget = BudgetTracker(prof.budget, calibrate=calibrate)
    drivers = {
        "ollama": OllamaDriver(),
        "openai_compat": OpenAICompatDriver(),
        "agent_cli": AgentCliDriver(),
        "gh_models": GhModelsDriver(),
    }
    router = TieredRouter(
        endpoints=endpoints,
        drivers=drivers,
        guard=guard,
        budget=budget,
        store=store,
        run_id=run_id,
    )
    return router, Rehydrator(vault)


def run_probe_command(args: argparse.Namespace, *, load_profile: Callable[[str], TargetProfile]) -> int:
    """Execute deterministic probes inside an isolated sandbox."""
    prof = load_profile(args.target)
    matrix = PermissionMatrix.load(overrides=prof.matrix_overrides)
    probe_names = [p.strip() for p in args.probes.split(",") if p.strip()]
    unknown = [p for p in probe_names if p not in PROBE_REGISTRY]
    if unknown:
        print(f"Unknown probe(s): {unknown}", file=sys.stderr)
        return 2

    target_sha = _default_target_sha(prof, args.sha)
    run_id = f"run_{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}_{uuid.uuid4().hex[:4]}"
    t0 = time.perf_counter()

    outcomes: list[ProbeOutcome] = []
    run_dir = get_target_dir(prof.name) / "runs" / run_id
    patch_res = None
    with FindingsStore(prof.name) as store:
        run_rec = RunRecord(
            run_id=run_id,
            target=prof.name,
            target_sha=target_sha,
            matrix_hash=matrix.matrix_hash,
        )
        store.start_run(run_rec)
        final_status = "completed"
        try:
            with ExecSandbox(prof, target_sha, keep=args.keep_sandbox) as exec_dir:
                ctx = ProbeContext(
                    profile=prof,
                    exec_dir=exec_dir,
                    target_sha=target_sha,
                    run_id=run_id,
                    store=store,
                    diff_range=getattr(args, "range", None),
                    diff_only=bool(getattr(args, "diff_only", False)),
                )
                for pname in probe_names:
                    out = PROBE_REGISTRY[pname].run(ctx)
                    outcomes.append(out)
                    for finding in out.findings:
                        store.upsert_finding(finding, run_id)
                if args.brief_patch:
                    brief_cands = [
                        f
                        for o in outcomes
                        for f in o.findings
                        if f.severity in ("critical", "high") or f.probe != "static_lint"
                    ]
                    patch_res = generate_brief_patch(
                        brief_cands,
                        profile=prof,
                        exec_dir=exec_dir,
                        output_dir=run_dir,
                        run_id=run_id,
                        target_sha=target_sha,
                    )
                if any(o.status == "error" for o in outcomes):
                    final_status = "error"
        except Exception:
            store.finish_run(run_id, "error")
            raise
        store.finish_run(run_id, final_status)
        run_rec = run_rec.model_copy(update={"status": final_status})
        md_path, json_path = write_report(
            run_dir,
            run_rec,
            outcomes,
            store,
            duration_s=time.perf_counter() - t0,
        )
        all_findings = [f for o in outcomes for f in o.findings]
        sarif_path: Path | None = None
        if getattr(args, "sarif", None):
            sarif_path = write_sarif_report(Path(args.sarif), outcomes, store=store)
        gate_rc = compute_ci_gate_exit_code(
            all_findings,
            store,
            fail_on=getattr(args, "fail_on", None),
        )

    total_findings = len(all_findings)
    print(f"Run {run_id} ({final_status}): {total_findings} finding(s)")
    for o in outcomes:
        print(f"  - {o.probe}: status={o.status} findings={len(o.findings)} summary={o.summary}")
    if patch_res is not None:
        print(f"Patch:  {patch_res.patch_path} ({patch_res.brief_id}, {patch_res.findings_included} finding(s))")
    print(f"Report: {md_path}")
    print(f"JSON:   {json_path}")
    print(f"HTML:   {run_dir / 'report.html'}")
    if sarif_path is not None:
        print(f"SARIF:  {sarif_path}")
    return 2 if final_status == "error" else gate_rc


def _cmd_verify_claims(args: argparse.Namespace, *, load_profile: Callable[[str], TargetProfile]) -> int:
    prof = load_profile(args.target)
    matrix = PermissionMatrix.load(overrides=prof.matrix_overrides)
    target_sha = _default_target_sha(prof, args.sha)
    run_id = f"run_{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}_{uuid.uuid4().hex[:4]}"
    t0 = time.perf_counter()

    probe = ClaimVerifierProbe(
        item_filter=args.item,
        skip_revert_proof=args.skip_revert_proof,
    )
    outcomes: list[ProbeOutcome] = []
    with FindingsStore(prof.name) as store:
        run_rec = RunRecord(
            run_id=run_id,
            target=prof.name,
            target_sha=target_sha,
            matrix_hash=matrix.matrix_hash,
        )
        store.start_run(run_rec)
        final_status = "completed"
        try:
            with ExecSandbox(prof, target_sha, keep=args.keep_sandbox) as exec_dir:
                ctx = ProbeContext(
                    profile=prof,
                    exec_dir=exec_dir,
                    target_sha=target_sha,
                    run_id=run_id,
                    store=store,
                )
                out = probe.run(ctx)
                outcomes.append(out)
                for finding in out.findings:
                    store.upsert_finding(finding, run_id)
                if out.status == "error":
                    final_status = "error"
        except Exception:
            store.finish_run(run_id, "error")
            raise
        store.finish_run(run_id, final_status)
        run_rec = run_rec.model_copy(update={"status": final_status})
        run_dir = get_target_dir(prof.name) / "runs" / run_id
        md_path, json_path = write_report(
            run_dir,
            run_rec,
            outcomes,
            store,
            duration_s=time.perf_counter() - t0,
        )

    out0 = outcomes[0]
    print(f"Verify-Claims {run_id} ({final_status}): {len(out0.findings)} finding(s)")
    print(
        "  Summary: "
        f"total={out0.summary.get('total_claims', 0)} "
        f"supports={out0.summary.get('evidence_supports', 0)} "
        f"contradicts={out0.summary.get('evidence_contradicts', 0)} "
        f"inconclusive={out0.summary.get('inconclusive', 0)}"
    )
    for row in out0.summary.get("claims", []):
        notes_s = f" [{', '.join(row['notes'])}]" if row.get("notes") else ""
        print(
            f"  - {row['claim_id']:<8} {row['verdict']:<20} "
            f"C1={row['c1_git']} C2={row['c2_scope']} C3={row['c3_tests']} C4={row['c4_revert']}{notes_s}"
        )
    print(f"Report: {md_path}")
    print(f"JSON:   {json_path}")
    return 2 if final_status == "error" else 0


def _cmd_review(args: argparse.Namespace, *, load_profile: Callable[[str], TargetProfile]) -> int:
    prof = load_profile(args.target)
    matrix = PermissionMatrix.load(overrides=prof.matrix_overrides)
    min_tier = parse_tier(args.min_tier)
    max_tier = parse_tier(args.max_tier)
    if min_tier > max_tier:
        print(f"Invalid tier bounds: min_tier={min_tier.name} > max_tier={max_tier.name}", file=sys.stderr)
        return 2
    probe_names = [p.strip() for p in args.probes.split(",") if p.strip()]
    unknown = [p for p in probe_names if p not in PROBE_REGISTRY]
    if unknown:
        print(f"Unknown probe(s): {unknown}", file=sys.stderr)
        return 2

    target_sha = _default_target_sha(prof, args.sha)
    since_sha = args.range.split("..", 1)[0] if args.range and ".." in args.range else None
    run_id = f"run_{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}_{uuid.uuid4().hex[:4]}"
    t0 = time.perf_counter()

    outcomes: list[ProbeOutcome] = []
    run_dir = get_target_dir(prof.name) / "runs" / run_id
    patch_res = None
    with FindingsStore(prof.name) as store, TokenVault(prof.name, db_path=get_vault_db_path(prof.name)) as vault:
        run_rec = RunRecord(
            run_id=run_id,
            target=prof.name,
            target_sha=target_sha,
            since_sha=since_sha,
            matrix_hash=matrix.matrix_hash,
        )
        store.start_run(run_rec)
        final_status = "completed"
        try:
            with ExecSandbox(prof, target_sha, keep=args.keep_sandbox) as exec_dir:
                router, rehydrator = _build_router_and_rehydrator(
                    prof, matrix, exec_dir, vault, store, run_id, target_sha, calibrate=bool(args.calibrate)
                )
                ctx = ProbeContext(
                    profile=prof,
                    exec_dir=exec_dir,
                    target_sha=target_sha,
                    run_id=run_id,
                    store=store,
                    router=router,
                    rehydrator=rehydrator,
                    min_tier=min_tier,
                    max_tier=max_tier,
                    diff_range=args.range,
                    diff_only=bool(args.diff_only),
                    max_files=args.max_files,
                )
                for pname in probe_names:
                    out = PROBE_REGISTRY[pname].run(ctx)
                    outcomes.append(out)
                    for finding in out.findings:
                        store.upsert_finding(finding, run_id)
                        if pname == "static_lint" and finding.severity in ("critical", "high") and finding.category == "bug":
                            ctx.candidate_findings.append(finding)
                if args.brief_patch:
                    brief_cands: list[Finding] = [
                        f
                        for o in outcomes
                        for f in o.findings
                        if f.severity in ("critical", "high") or f.probe != "static_lint"
                    ]
                    patch_res = generate_brief_patch(
                        brief_cands,
                        profile=prof,
                        exec_dir=exec_dir,
                        output_dir=run_dir,
                        run_id=run_id,
                        target_sha=target_sha,
                    )
                if any(o.status == "error" for o in outcomes):
                    final_status = "error"
        except Exception:
            store.finish_run(run_id, "error")
            raise
        store.finish_run(run_id, final_status)
        run_rec = run_rec.model_copy(update={"status": final_status})
        md_path, json_path = write_report(
            run_dir,
            run_rec,
            outcomes,
            store,
            duration_s=time.perf_counter() - t0,
        )
        all_findings = [f for o in outcomes for f in o.findings]
        sarif_path: Path | None = None
        if getattr(args, "sarif", None):
            sarif_path = write_sarif_report(Path(args.sarif), outcomes, store=store)
        gate_rc = compute_ci_gate_exit_code(
            all_findings,
            store,
            fail_on=getattr(args, "fail_on", None),
        )

    total_findings = len(all_findings)
    print(f"Review {run_id} ({final_status}, min_tier={min_tier.name}, max_tier={max_tier.name}): {total_findings} finding(s)")
    for o in outcomes:
        print(f"  - {o.probe}: status={o.status} findings={len(o.findings)} summary={o.summary}")
    if patch_res is not None:
        print(f"Patch:  {patch_res.patch_path} ({patch_res.brief_id}, {patch_res.findings_included} finding(s))")
    print(f"Report: {md_path}")
    print(f"JSON:   {json_path}")
    print(f"HTML:   {run_dir / 'report.html'}")
    if sarif_path is not None:
        print(f"SARIF:  {sarif_path}")
    return 2 if final_status == "error" else gate_rc


def _cmd_gc(_args: argparse.Namespace) -> int:
    removed = sandbox_gc()
    print(f"Removed {removed} sandbox directory(ies).")
    return 0


def _cmd_mcp(args: argparse.Namespace) -> int:
    profile = getattr(args, "profile", "standalone") or "standalone"
    return serve_stdio(
        server=McpServer(
            check_runner=run_smart_check,
            plan_runner=run_project_plan,
            profile=profile,
        )
    )


def _cmd_gateway_ask(args: argparse.Namespace) -> int:
    try:
        if getattr(args, "in_file", None):
            raw_text = Path(args.in_file).read_text(encoding="utf-8")
        else:
            raw_text = sys.stdin.read()
        payload = json.loads(raw_text)
        response = handle_gateway_ask(payload)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"gateway ask invalid input: {exc}", file=sys.stderr)
        return 2

    rendered = json.dumps(response, indent=2) + "\n"
    if getattr(args, "out_file", None):
        out_path = Path(args.out_file)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0


def _cmd_fix(args: argparse.Namespace, *, load_profile: Callable[[str], TargetProfile]) -> int:
    prof = load_profile(args.target)
    matrix = PermissionMatrix.load(overrides=prof.matrix_overrides)
    min_tier = parse_tier(args.min_tier)
    max_tier = parse_tier(args.max_tier)
    if min_tier > max_tier:
        print(f"Invalid tier bounds: min_tier={min_tier.name} > max_tier={max_tier.name}", file=sys.stderr)
        return 2
    target_sha = _default_target_sha(prof, args.sha)
    run_id = f"fix_{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}_{uuid.uuid4().hex[:4]}"
    run_dir = get_target_dir(prof.name) / "runs" / run_id

    with FindingsStore(prof.name) as store, TokenVault(prof.name, db_path=get_vault_db_path(prof.name)) as vault:
        row = store.get_finding_row(args.fingerprint)
        if row is None:
            print(f"Unknown finding fingerprint: {args.fingerprint}", file=sys.stderr)
            return 2
        finding = Finding.model_validate_json(row["json"]).model_copy(update={"target_sha": target_sha})
        store.start_run(
            RunRecord(
                run_id=run_id,
                target=prof.name,
                target_sha=target_sha,
                matrix_hash=matrix.matrix_hash,
            )
        )
        with ExecSandbox(prof, target_sha, keep=args.keep_sandbox) as exec_dir:
            router, rehydrator = _build_router_and_rehydrator(
                prof, matrix, exec_dir, vault, store, run_id, target_sha
            )
            res = run_fix_loop(
                finding,
                profile=prof,
                exec_dir=exec_dir,
                output_dir=run_dir,
                router=router,
                rehydrator=rehydrator,
                store=store,
                run_id=run_id,
                min_tier=min_tier,
                max_tier=max_tier,
                max_attempts=args.max_attempts,
            )
        final_status = "completed" if res.status == "fix_verified_in_sandbox" else "error"
        store.finish_run(run_id, final_status)

    print(
        f"Fix {run_id}: status={res.status} attempts={res.attempts} "
        f"endpoint={res.endpoint_id} detail={res.detail}"
    )
    if res.patch_path:
        print(f"Patch: {res.patch_path}")
    return 0 if res.status == "fix_verified_in_sandbox" else 2


def register_execution_commands(
    sub: argparse._SubParsersAction[Any],
    *,
    load_profile: Callable[[str], TargetProfile],
) -> None:
    """Register `run`, `verify-claims`, `review`, `gc`, `mcp`, and `fix` CLI commands."""
    p_run = sub.add_parser("run", help="Run deterministic probes in an isolated sandbox")
    p_run.add_argument("--target", required=True)
    p_run.add_argument("--sha", default=None)
    p_run.add_argument("--range", default=None)
    p_run.add_argument("--diff-only", action="store_true")
    p_run.add_argument("--probes", default="test_suite,static_lint,guardrails")
    p_run.add_argument("--keep-sandbox", action="store_true")
    p_run.add_argument("--brief-patch", action="store_true")
    p_run.add_argument("--sarif", default=None, help="Optional SARIF 2.1.0 output file path")
    p_run.add_argument("--fail-on", default=None, choices=["critical", "high", "medium", "low"])
    p_run.set_defaults(func=lambda args: run_probe_command(args, load_profile=load_profile))

    p_vc = sub.add_parser("verify-claims", help="Verify tracked Unverified claims (C1-C4) in sandbox")
    p_vc.add_argument("--target", required=True)
    p_vc.add_argument("--item", default=None)
    p_vc.add_argument("--sha", default=None)
    p_vc.add_argument("--skip-revert-proof", action="store_true")
    p_vc.add_argument("--keep-sandbox", action="store_true")
    p_vc.set_defaults(func=lambda args: _cmd_verify_claims(args, load_profile=load_profile))

    p_rev = sub.add_parser("review", help="Run multi-model review, test_gap repros, and optional exploration")
    p_rev.add_argument("--target", required=True)
    p_rev.add_argument("--range", default=None)
    p_rev.add_argument("--diff-only", action="store_true")
    p_rev.add_argument("--min-tier", default="T0_LOCAL", choices=["T0_LOCAL", "T1_TRUSTED_HOST", "T2_ENTERPRISE", "T3_PUBLIC"])
    p_rev.add_argument("--max-tier", default="T0_LOCAL", choices=["T0_LOCAL", "T1_TRUSTED_HOST", "T2_ENTERPRISE", "T3_PUBLIC"])
    p_rev.add_argument("--probes", default="static_lint,llm_review,test_gap")
    p_rev.add_argument("--max-files", type=int, default=6)
    p_rev.add_argument("--sha", default=None)
    p_rev.add_argument("--keep-sandbox", action="store_true")
    p_rev.add_argument("--brief-patch", action="store_true")
    p_rev.add_argument("--calibrate", action="store_true")
    p_rev.add_argument("--sarif", default=None, help="Optional SARIF 2.1.0 output file path")
    p_rev.add_argument("--fail-on", default=None, choices=["critical", "high", "medium", "low"])
    p_rev.set_defaults(func=lambda args: _cmd_review(args, load_profile=load_profile))

    p_gc = sub.add_parser("gc", help="Remove leftover sandbox directories")
    p_gc.set_defaults(func=_cmd_gc)

    p_mcp = sub.add_parser("mcp", help="Run stdio JSON-RPC 2.0 MCP server")
    p_mcp.add_argument(
        "--profile",
        default="standalone",
        choices=["standalone", "suite"],
        help="MCP tool surface profile (standalone=17 tools, suite=9 lab-exclusive tools)",
    )
    p_mcp.set_defaults(func=_cmd_mcp)

    p_fix = sub.add_parser("fix", help="Generate and sandbox-verify a fix patch for one finding")
    p_fix.add_argument("--target", required=True)
    p_fix.add_argument("--fingerprint", required=True)
    p_fix.add_argument("--min-tier", default="T0_LOCAL", choices=["T0_LOCAL", "T1_TRUSTED_HOST", "T2_ENTERPRISE", "T3_PUBLIC"])
    p_fix.add_argument("--max-tier", default="T0_LOCAL", choices=["T0_LOCAL", "T1_TRUSTED_HOST", "T2_ENTERPRISE", "T3_PUBLIC"])
    p_fix.add_argument("--sha", default=None)
    p_fix.add_argument("--max-attempts", type=int, default=3)
    p_fix.add_argument("--keep-sandbox", action="store_true")
    p_fix.set_defaults(func=lambda args: _cmd_fix(args, load_profile=load_profile))

    p_gw = sub.add_parser("gateway", help="Delegated privacy-sovereign model gateway operations")
    gw_sub = p_gw.add_subparsers(dest="gateway_cmd", required=True)
    p_gw_ask = gw_sub.add_parser("ask", help="Execute a gateway-ask.v1 JSON request with 4-tier redaction")
    p_gw_ask.add_argument("--stdin-json", action="store_true", help="Read gateway-ask.v1 JSON request from stdin")
    p_gw_ask.add_argument("--in", dest="in_file", default=None, help="Input gateway-ask.v1 JSON file path")
    p_gw_ask.add_argument("--out", dest="out_file", default=None, help="Output gateway-ask.v1 response file path")
    p_gw_ask.set_defaults(func=_cmd_gateway_ask)
