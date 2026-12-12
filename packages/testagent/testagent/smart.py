"""Zero-config one-click adaptive testing facade layered above power-user TestAgent commands."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import time
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from testagent.config import (
    derive_target_name,
    load_models_config,
    load_target_profile,
    render_profile_toml,
)
from testagent.contracts import Finding, RunRecord, Severity, TargetProfile, Tier
from testagent.feedback import (
    build_proof_receipt,
    collect_store_telemetry,
    compute_ci_gate_exit_code,
    load_standing_rules,
    record_standing_rule_run_outcomes,
    rule_matches_run_context,
    write_proof_receipt,
    write_report,
    write_sarif_report,
)
from testagent.gateway import BudgetTracker, TieredRouter
from testagent.gateway.drivers import (
    AgentCliDriver,
    GhModelsDriver,
    OllamaDriver,
    OpenAICompatDriver,
    list_tags,
)
from testagent.paths import (
    get_default_models_example_path,
    get_models_config_path,
    get_target_dir,
    get_vault_db_path,
    resolve_file_ref,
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
from testagent.probes import PROBE_REGISTRY, ProbeContext, ProbeOutcome
from testagent.repo_reader import build_project_symbols_from_repo, resolve_ref
from testagent.sandbox import ExecSandbox
from testagent.store import FindingsStore, OracleType
from testagent.targets.triage import (
    ProjectFingerprint,
    ProjectTrait,
    RigorLevel,
    TriageProfile,
    TriageStatus,
    compute_policy_hash,
    escalation_triggers_for_rigor,
    get_triage_profile_path,
    load_triage_profile,
    profile_repository,
    render_triage_card,
    resolve_or_update_triage_profile,
)
from testagent.ui import check_playwright_available

SmartMode = Literal["quick", "standard", "deep"]
FocusArea = Literal["all", "code", "ui", "arch"]
_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class SmartCheckPlan:
    """Adaptive execution plan resolved from repository structure and local tooling."""

    target: str
    repo: str
    profile_path: Path
    auto_initialized: bool
    stack: str
    mode: SmartMode
    focus: FocusArea
    probes: list[str]
    diff_only: bool
    max_tier: Tier
    playwright_available: bool
    local_ollama_available: bool
    rigor: RigorLevel = "prototype"
    traits: list[ProjectTrait] = field(default_factory=list)
    triage_status: TriageStatus = "unconfirmed_default"
    triage_profile_path: Path | None = None
    disabled_components: dict[str, str] = field(default_factory=dict)
    escalation_triggers: list[str] = field(default_factory=list)
    active_standing_rules: list[str] = field(default_factory=list)
    policy_hash: str = ""
    notes: list[str] = field(default_factory=list)


def _repo_has_parent_commit(repo_path: Path) -> bool:
    proc = subprocess.run(
        ["git", "-C", str(repo_path), "rev-parse", "--verify", "HEAD~1"],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode == 0


def _probe_local_ollama_available() -> bool:
    models_path = get_models_config_path()
    if not models_path.exists():
        return False
    try:
        endpoints = load_models_config(models_path)
    except Exception:
        return False
    for ep in endpoints:
        if ep.enabled and ep.tier == Tier.T0_LOCAL and ep.driver == "ollama" and ep.base_url:
            try:
                tags = list_tags(ep.base_url, timeout_s=1.5)
                if tags:
                    return True
            except Exception:
                continue
    return False


def _ensure_models_and_wordlist(prof: TargetProfile) -> None:
    if prof.redaction_terms_ref:
        wl_path = resolve_file_ref(prof.redaction_terms_ref)
        wl_path.parent.mkdir(parents=True, exist_ok=True)
        if not wl_path.exists():
            wl_path.write_text("# Add one sensitive client, project, or business term per line.\n", encoding="utf-8")

    models_path = get_models_config_path()
    if not models_path.exists():
        models_path.parent.mkdir(parents=True, exist_ok=True)
        example_models = get_default_models_example_path()
        shutil.copyfile(example_models, models_path)


def build_smart_plan(
    repo_or_target: str,
    *,
    mode: SmartMode = "standard",
    focus: FocusArea = "all",
    target_name: str | None = None,
    allow_cloud: bool = False,
    rigor: RigorLevel | None = None,
    traits: str | Sequence[str] | None = None,
    confirm_triage: bool = False,
    persist_triage: bool = False,
) -> tuple[TargetProfile, SmartCheckPlan]:
    """Resolve or auto-initialize a TargetProfile, apply Step-1 Triage PolicyRouter, and select probes."""
    notes: list[str] = []
    cand_path = Path(repo_or_target)
    auto_initialized = False
    stack = "configured"
    fp: ProjectFingerprint | None = None

    if cand_path.exists() and cand_path.is_dir():
        repo_res = cand_path.resolve()
        resolve_ref(repo_res, "HEAD")
        derived = target_name or derive_target_name(repo_res)
        tdir = get_target_dir(derived)
        prof_path = tdir / "profile.toml"
        if prof_path.is_file():
            prof = load_target_profile(prof_path)
            if Path(prof.repo).resolve() != repo_res:
                raise ValueError(
                    f"Existing target '{derived}' points to '{prof.repo}', not '{repo_res}'. Pass --target <new_name>."
                )
        else:
            prof, fp = profile_repository(repo_res, rev="HEAD", target_name=derived)
            stack = fp.stack
            tdir.mkdir(parents=True, exist_ok=True)
            prof_path.write_text(render_profile_toml(prof), encoding="utf-8")
            _ensure_models_and_wordlist(prof)
            auto_initialized = True
    else:
        prof = load_target_profile(target_name or repo_or_target)
        prof_path = get_target_dir(prof.name) / "profile.toml"
        repo_res = Path(prof.repo).resolve()

    triage_prof, triage_path = resolve_or_update_triage_profile(
        repo_res,
        prof,
        rigor=rigor,
        traits=traits,
        confirm=confirm_triage,
        persist=persist_triage,
        fingerprint=fp,
    )
    if stack == "configured":
        stack = triage_prof.stack

    want_ui = focus in {"all", "ui"}
    has_ui = bool(prof.ui.start_cmd or prof.ui.base_url)
    ui_blocked_by_trait = (
        focus == "all"
        and "ui" not in triage_prof.traits
        and (triage_prof.confirmed or traits is not None)
    )
    if ui_blocked_by_trait and has_ui:
        want_ui = False
        notes.append("skipped_by_policy: ui probes disabled by trait policy (missing +ui)")

    pw_ok, pw_reason = check_playwright_available() if (want_ui and has_ui) else (False, "ui_not_configured")
    if want_ui and has_ui and not pw_ok:
        notes.append(f"playwright_unavailable ({pw_reason}); skipped UI probes")
    if focus == "ui" and not has_ui:
        notes.append("ui_focus_unconfigured: target has no [ui] start_cmd or base_url")
    elif want_ui and not has_ui and "ui" in triage_prof.traits and not ui_blocked_by_trait:
        notes.append(
            'ui_trait_unconfigured: +ui trait active but profile.toml lacks [ui] start_cmd or base_url '
            '(set start_cmd or base_url = "http://127.0.0.1:<port>")'
        )

    has_guardrails = bool(prof.commands.guardrails or prof.commands.ui_check)
    has_suite = bool(prof.commands.full_suite)

    probes: list[str] = []
    diff_only = False
    if mode == "quick":
        if _repo_has_parent_commit(repo_res):
            diff_only = True
        else:
            notes.append("single_commit_repo: diff_only fell back to full scan")

    if focus in {"all", "code"}:
        if mode != "quick" and has_suite:
            probes.append("test_suite")
        probes.append("static_lint")
        if has_guardrails:
            probes.append("guardrails")

    if focus == "arch" and prof.arch.enabled:
        probes.append("arch_audit")
    elif focus == "all" and prof.arch.enabled:
        skip_arch_proto = (
            triage_prof.rigor == "prototype"
            and "arch_fr" not in triage_prof.traits
            and (triage_prof.confirmed or rigor is not None)
        )
        if skip_arch_proto:
            notes.append("skipped_by_policy: arch_audit disabled for rigor=prototype without +arch_fr")
        else:
            probes.append("arch_audit")

    if want_ui and has_ui and pw_ok:
        probes.append("ui_smoke")

    ollama_ok = False
    max_tier = Tier.T2_ENTERPRISE if allow_cloud else Tier.T0_LOCAL
    if mode == "deep":
        ollama_ok = _probe_local_ollama_available()
        if ollama_ok or allow_cloud:
            if focus in {"all", "code"}:
                probes.append("llm_review")
            if focus == "arch" and prof.arch.enabled:
                probes.append("arch_advisor")
            elif focus == "all" and prof.arch.enabled and "arch_audit" in probes:
                probes.append("arch_advisor")
            if want_ui and has_ui and pw_ok:
                probes.extend(["ui_user_sim", "ui_vision"])
        else:
            notes.append("local_ollama_unavailable; skipped AI review/advisor/sim/vision (start Ollama or pass --allow-cloud)")

    approved_rules = [
        r
        for r in load_standing_rules(prof.name)
        if r.status == "approved" and rule_matches_run_context(r, rigor=triage_prof.rigor, traits=triage_prof.traits)
    ]
    active_standing_rules: list[str] = []
    for rule in approved_rules:
        active_standing_rules.append(rule.rule_id)
        if (
            rule.action == "prioritize_probe_for:architecture"
            and prof.arch.enabled
            and focus in ("all", "arch")
            and "arch_audit" not in probes
        ):
            probes.append("arch_audit")
    if active_standing_rules:
        notes.append(f"standing_rules_active: {', '.join(active_standing_rules[:5])}")

    return prof, SmartCheckPlan(
        target=prof.name,
        repo=str(repo_res),
        profile_path=prof_path,
        auto_initialized=auto_initialized,
        stack=stack,
        mode=mode,
        focus=focus,
        probes=probes,
        diff_only=diff_only,
        max_tier=max_tier,
        playwright_available=pw_ok,
        local_ollama_available=ollama_ok,
        rigor=triage_prof.rigor,
        traits=list(triage_prof.traits),
        triage_status=triage_prof.triage_status,
        triage_profile_path=triage_path,
        disabled_components=dict(triage_prof.disabled_components),
        escalation_triggers=escalation_triggers_for_rigor(triage_prof.rigor),
        active_standing_rules=active_standing_rules,
        policy_hash=triage_prof.policy_hash,
        notes=notes,
    )


def _sync_triage_snapshot(store: FindingsStore, plan: SmartCheckPlan, triage_prof: TriageProfile | None) -> None:
    policy_hash = (
        triage_prof.policy_hash
        if triage_prof is not None
        else (plan.policy_hash or compute_policy_hash(plan.rigor, plan.traits))
    )
    signals = dict(triage_prof.trait_evidence) if triage_prof is not None else {}
    store.record_triage_snapshot(
        rigor=plan.rigor,
        traits=plan.traits,
        confirmed=(plan.triage_status == "confirmed"),
        policy_hash=policy_hash,
        signals=signals,
    )


_VOLATILE_SUMMARY_KEYS = frozenset(
    {
        "duration_s",
        "elapsed_s",
        "prev_baseline",
        "captured_screenshots",
        "visual_diff_artifacts",
        "diff_only_routes",
    }
)


def _evaluate_probe_invariant_outcome(out: ProbeOutcome) -> bool | None:
    if out.probe == "arch_audit":
        return not any(
            (f.rule_id in {"arch_cycle", "arch_layer_violation", "arch_fr_coupled", "arch_fr_upper_triangle"})
            or f.severity in ("critical", "high")
            for f in out.findings
        )
    if out.probe == "test_suite":
        passed_cnt = int(out.summary.get("passed", 0))
        failed_cnt = int(out.summary.get("failed", 0))
        if passed_cnt == 0 and failed_cnt == 0:
            return None
        return out.status == "ok" and failed_cnt == 0 and passed_cnt > 0 and len(out.findings) == 0
    if int(out.summary.get("routes_swept", 0)) == 0:
        return None
    return out.status == "ok" and len(out.findings) == 0


def _sync_verified_invariants(
    store: FindingsStore,
    plan: SmartCheckPlan,
    outcomes: Sequence[ProbeOutcome],
    target_sha: str,
) -> None:
    """Persist and evaluate deterministic invariants automatically for production/high_risk runs."""
    if plan.rigor not in ("production", "high_risk"):
        return
    probe_map: dict[str, tuple[str, OracleType, str]] = {
        "arch_audit": ("arch:core_invariants", "arch_rule", "testagent.arch.toml"),
        "test_suite": ("tests:suite_pass", "pytest_nodeid", "commands.full_suite"),
        "ui_smoke": ("ui:smoke_contracts", "ui_route_contract", "ui.feature_map"),
    }
    existing = {str(r["invariant_id"]): r for r in store.list_invariants(limit=200)}
    for out in outcomes:
        spec = probe_map.get(out.probe)
        if spec is None or out.status in ("skipped_by_policy", "tool_unavailable", "error"):
            continue
        passed = _evaluate_probe_invariant_outcome(out)
        if passed is None:
            continue
        inv_id, oracle_type, oracle_ref = spec
        if inv_id in existing and existing[inv_id]["status"] == "retired":
            continue
        stable_summary = {k: v for k, v in out.summary.items() if k not in _VOLATILE_SUMMARY_KEYS}
        summary_canon = json.dumps(stable_summary, sort_keys=True, separators=(",", ":"), default=str)
        spec_hash = hashlib.sha256(f"{inv_id}:{summary_canon}".encode()).hexdigest()[:16]
        if inv_id not in existing:
            if passed:
                store.record_verified_invariant(
                    invariant_id=inv_id,
                    oracle_type=oracle_type,
                    oracle_ref=oracle_ref,
                    spec_hash=spec_hash,
                    last_verified_sha=target_sha,
                    confirmed_by="auto",
                )
        else:
            store.evaluate_invariant(
                invariant_id=inv_id,
                passed=passed,
                current_sha=target_sha,
                current_spec_hash=spec_hash,
            )


def run_project_plan(
    repo_or_target: str,
    *,
    target_name: str | None = None,
    rigor: RigorLevel | None = None,
    traits: str | Sequence[str] | None = None,
    confirm: bool = False,
    mode: SmartMode = "standard",
    focus: FocusArea = "all",
    allow_cloud: bool = False,
) -> tuple[int, dict[str, Any], str]:
    """Execute Step-1 Project Intake Triage and render the scannable Triage Card (zero target writes)."""
    prof, plan = build_smart_plan(
        repo_or_target,
        mode=mode,
        focus=focus,
        target_name=target_name,
        allow_cloud=allow_cloud,
        rigor=rigor,
        traits=traits,
        confirm_triage=confirm,
        persist_triage=True,
    )
    triage_prof = load_triage_profile(prof.name)
    assert triage_prof is not None
    with FindingsStore(prof.name) as store:
        _sync_triage_snapshot(store, plan, triage_prof)
    triage_path = plan.triage_profile_path or get_triage_profile_path(prof.name)
    card = render_triage_card(
        triage_prof,
        triage_path=triage_path,
        planned_probes=plan.probes,
        mode=plan.mode,
        focus=plan.focus,
        max_tier=plan.max_tier.name,
        escalation_triggers=plan.escalation_triggers,
    )
    payload = {
        "target": prof.name,
        "repo": plan.repo,
        "profile_path": str(plan.profile_path),
        "triage_path": str(triage_path),
        "auto_initialized": plan.auto_initialized,
        "triage": triage_prof.model_dump(mode="json"),
        "planned_probes": list(plan.probes),
        "mode": plan.mode,
        "focus": plan.focus,
        "max_tier": plan.max_tier.name,
        "escalation_triggers": list(plan.escalation_triggers),
        "notes": list(plan.notes),
    }
    return 0, payload, card


def render_guided_summary(
    plan: SmartCheckPlan,
    *,
    run_id: str,
    outcomes: Sequence[ProbeOutcome],
    findings: Sequence[Finding],
    report_html: Path,
    sarif_path: Path,
    exit_code: int,
    new_in_run_fingerprints: set[str] | None = None,
) -> str:
    """Format a concise, actionable scorecard and next-step commands for non-expert users."""
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        if f.severity in counts:
            counts[f.severity] += 1

    traits_lbl = ", ".join(f"+{t}" for t in plan.traits)
    lines = [
        f"=== TestAgent Check ({plan.mode}) : {plan.target} ===",
        f"Run:    {run_id} | Gate Exit: {exit_code} | Focus: {plan.focus} | Stack: {plan.stack} | Diff-Only: {plan.diff_only}",
        f"Triage: rigor={plan.rigor} | traits=[{traits_lbl}] | status={plan.triage_status}",
        f"Probes: {', '.join(plan.probes)}",
    ]
    if plan.auto_initialized:
        lines.append(f"Setup:  Auto-initialized profile -> {plan.profile_path}")
    for note in plan.notes:
        lines.append(f"Note:   {note}")

    lines.append("")
    lines.append(
        f"Summary ({len(findings)} finding(s)): "
        f"critical={counts['critical']} high={counts['high']} medium={counts['medium']} low={counts['low']}"
    )
    for out in outcomes:
        lines.append(f"  - {out.probe:<14} status={out.status:<18} findings={len(out.findings)}")

    new_fps = new_in_run_fingerprints or set()
    sorted_findings = sorted(
        findings,
        key=lambda f: (0 if f.fingerprint in new_fps else 1, _SEV_RANK.get(f.severity, 9), f.probe, f.fingerprint),
    )
    if sorted_findings:
        lines.extend(["", "Top Findings:"])
        for f in sorted_findings[:5]:
            loc = f"{f.path}:{f.line_start}" if (f.path and f.line_start) else (f.path or "-")
            reg_tag = "[P2/NEW] " if f.fingerprint in new_fps else ""
            lines.append(f"  {reg_tag}[{f.severity.upper()}] {f.rule_id or f.probe} ({loc}) - {f.title} [fp={f.fingerprint}]")

    lines.extend(
        [
            "",
            "Reports:",
            f"  HTML:   {report_html}",
            f"  SARIF:  {sarif_path}",
            "",
            "Next Actions:",
            f"  - Open interactive report: {report_html}",
        ]
    )
    if sorted_findings:
        top_fp = sorted_findings[0].fingerprint
        lines.append(
            f'  - Suppress accepted item:  .venv\\Scripts\\python -m testagent.cli triage --target {plan.target} --fingerprint {top_fp} --lifecycle wont_fix --reason "accepted"'
        )
    if any(p in plan.probes for p in ("ui_smoke", "ui_user_sim")):
        lines.append(
            f"  - View UI Feature Map:     .venv\\Scripts\\python -m testagent.cli ui map --target {plan.target} --mermaid"
        )
    if any(out.probe == "ui_smoke" and int(out.summary.get("visual_regressions") or 0) > 0 for out in outcomes):
        lines.append(
            f"  - Approve UI baseline:     .venv\\Scripts\\python -m testagent.cli ui approve-baseline --target {plan.target}"
        )
    if any(p in plan.probes for p in ("arch_audit", "arch_advisor")):
        lines.append(
            f"  - View Arch Map:           .venv\\Scripts\\python -m testagent.cli arch map --target {plan.target} --mermaid"
        )
        lines.append(
            f"  - View Refactor Plan:      .venv\\Scripts\\python -m testagent.cli arch plan --target {plan.target}"
        )
    lines.append(
        f"  - Generate CI workflow:    .venv\\Scripts\\python -m testagent.cli ci init --provider github --target {plan.target} --probes {','.join(plan.probes)}"
    )
    return "\n".join(lines)


def run_smart_check(
    repo_or_target: str,
    *,
    mode: SmartMode = "standard",
    focus: FocusArea = "all",
    target_name: str | None = None,
    fail_on: Severity | None = None,
    dry_run: bool = False,
    allow_cloud: bool = False,
    keep_sandbox: bool = False,
    rigor: RigorLevel | None = None,
    traits: str | Sequence[str] | None = None,
    receipt_out: Path | None = None,
) -> tuple[int, str]:
    """Execute one-click adaptive check and return `(exit_code, formatted_summary)`."""
    prof, plan = build_smart_plan(
        repo_or_target,
        mode=mode,
        focus=focus,
        target_name=target_name,
        allow_cloud=allow_cloud,
        rigor=rigor,
        traits=traits,
    )
    if dry_run:
        traits_lbl = ", ".join(f"+{t}" for t in plan.traits)
        preview = [
            f"=== TestAgent Check Dry-Run ({plan.mode}) : {plan.target} ===",
            f"Repo:    {plan.repo}",
            f"Profile: {plan.profile_path} (auto_initialized={plan.auto_initialized})",
            f"Triage:  rigor={plan.rigor} | traits=[{traits_lbl}] | status={plan.triage_status}",
            f"Probes:  {', '.join(plan.probes)}",
            f"Options: focus={plan.focus}, diff_only={plan.diff_only}, max_tier={plan.max_tier.name}, playwright={plan.playwright_available}, ollama={plan.local_ollama_available}",
        ]
        for note in plan.notes:
            preview.append(f"Note:    {note}")
        return 0, "\n".join(preview)

    matrix = PermissionMatrix.load(overrides=prof.matrix_overrides)
    target_sha = resolve_ref(Path(prof.repo), prof.default_ref or "HEAD")
    run_id = f"chk_{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}_{uuid.uuid4().hex[:4]}"
    run_dir = get_target_dir(prof.name) / "runs" / run_id
    t0 = time.perf_counter()
    outcomes: list[ProbeOutcome] = []
    needs_router = any(p in {"llm_review", "ui_user_sim", "ui_vision"} for p in plan.probes)

    with FindingsStore(prof.name) as store, TokenVault(prof.name, db_path=get_vault_db_path(prof.name)) as vault:
        _sync_triage_snapshot(store, plan, load_triage_profile(prof.name))
        run_rec = RunRecord(run_id=run_id, target=prof.name, target_sha=target_sha, matrix_hash=matrix.matrix_hash)
        store.start_run(
            run_rec,
            run_context={
                "rigor": plan.rigor,
                "traits": list(plan.traits),
                "mode": plan.mode,
                "max_tier": plan.max_tier.name,
            },
        )
        final_status = "completed"
        try:
            with ExecSandbox(prof, target_sha, keep=keep_sandbox) as exec_dir:
                router = None
                rehydrator = None
                if needs_router:
                    models_path = get_models_config_path()
                    if not models_path.exists():
                        models_path = get_default_models_example_path()
                    endpoints = load_models_config(models_path)
                    wl_terms, _ = load_wordlist(prof.redaction_terms_ref)
                    proj_syms = build_project_symbols_from_repo(Path(prof.repo), prof, rev=target_sha)
                    pipe = FilterPipeline(matrix=matrix, vault=vault, profile=prof, project_symbols=proj_syms)
                    auditor = EgressAuditor(matrix=matrix, wordlist_terms=wl_terms, presidio_model=prof.presidio_model)
                    guard = EgressGuard(
                        pipeline=pipe,
                        auditor=auditor,
                        file_reader=lambda rel: (exec_dir / rel).read_text(encoding="utf-8", errors="replace"),
                        ledger=store,
                        run_id=run_id,
                    )
                    router = TieredRouter(
                        endpoints=endpoints,
                        drivers={
                            "ollama": OllamaDriver(),
                            "openai_compat": OpenAICompatDriver(),
                            "agent_cli": AgentCliDriver(),
                            "gh_models": GhModelsDriver(),
                        },
                        guard=guard,
                        budget=BudgetTracker(prof.budget),
                        store=store,
                        run_id=run_id,
                    )
                    rehydrator = Rehydrator(vault)

                ctx = ProbeContext(
                    profile=prof,
                    exec_dir=exec_dir,
                    target_sha=target_sha,
                    run_id=run_id,
                    store=store,
                    router=router,
                    rehydrator=rehydrator,
                    min_tier=Tier.T0_LOCAL,
                    max_tier=plan.max_tier,
                    diff_only=plan.diff_only,
                )
                for pname in plan.probes:
                    out = PROBE_REGISTRY[pname].run(ctx)
                    outcomes.append(out)
                    for finding in out.findings:
                        store.upsert_finding(finding, run_id)
                        ctx.candidate_findings.append(finding)
                if any(o.status == "error" for o in outcomes):
                    final_status = "error"
        except Exception:
            store.finish_run(run_id, "error")
            raise

        store.finish_run(run_id, final_status)
        _sync_verified_invariants(store, plan, outcomes, target_sha)
        run_rec = run_rec.model_copy(update={"status": final_status})
        write_report(run_dir, run_rec, outcomes, store, duration_s=time.perf_counter() - t0)
        sarif_path = write_sarif_report(run_dir / "report.sarif", outcomes, store=store)
        all_findings = [f for o in outcomes for f in o.findings]
        record_standing_rule_run_outcomes(
            prof.name,
            findings=all_findings,
            rigor=plan.rigor,
            traits=plan.traits,
        )
        gate_rc = compute_ci_gate_exit_code(all_findings, store, fail_on=fail_on)
        has_prior_completed = any(
            r["run_id"] != run_id and r.get("status") == "completed" for r in store.list_runs(limit=10)
        )
        new_in_run_fps = (
            {str(r["fingerprint"]) for r in store.list_findings(limit=500) if r.get("first_seen_run") == run_id}
            if has_prior_completed
            else set()
        )
        rc = 2 if final_status == "error" else gate_rc
        receipt = build_proof_receipt(
            run_id=run_id,
            target_name=prof.name,
            repo_path=Path(prof.repo),
            head_sha=target_sha,
            mode=plan.mode,
            rigor=plan.rigor,
            traits=plan.traits,
            outcomes=outcomes,
            final_status=final_status,
            gate_rc=rc,
            report_json_path=run_dir / "report.json",
            sarif_path=sarif_path,
            telemetry=collect_store_telemetry(store, prof.name),
        )
        write_proof_receipt(run_dir / "proof_receipt.json", receipt)
        if receipt_out is not None:
            write_proof_receipt(receipt_out, receipt)
        summary = render_guided_summary(
            plan,
            run_id=run_id,
            outcomes=outcomes,
            findings=all_findings,
            report_html=run_dir / "report.html",
            sarif_path=sarif_path,
            exit_code=rc,
            new_in_run_fingerprints=new_in_run_fps,
        )
        return rc, summary
