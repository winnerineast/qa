"""Triggers, telemetry budgets, triage, and CI template CLI subcommands."""

from __future__ import annotations

import argparse
import json
import sys
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

from testagent.commands.execution import run_probe_command
from testagent.contracts import TargetProfile
from testagent.feedback import (
    analyze_process_history,
    approve_standing_rule,
    build_comprehension_brief,
    collect_process_aggregates,
    load_standing_rules,
    render_comprehension_brief_markdown,
    replay_standing_rules_for_target,
    retire_standing_rule,
    save_standing_rules,
    write_ci_template,
    write_comprehension_brief,
)
from testagent.gateway import suggest_budget_toml, summarize_budget_history
from testagent.repo_reader import resolve_ref
from testagent.store import FindingsStore
from testagent.triggers import enqueue_sha, render_schtasks_command, watch_target


def _default_target_sha(prof: TargetProfile, explicit_sha: str | None) -> str:
    if explicit_sha:
        return explicit_sha
    return resolve_ref(Path(prof.repo), prof.default_ref or "HEAD")


def _cmd_enqueue(args: argparse.Namespace, *, load_profile: Callable[[str], TargetProfile]) -> int:
    prof = load_profile(args.target)
    sha = _default_target_sha(prof, args.sha)
    qpath = enqueue_sha(prof.name, sha, reason=args.reason)
    print(f"Enqueued {sha} for '{prof.name}' -> {qpath}")
    return 0


def _cmd_watch(args: argparse.Namespace, *, load_profile: Callable[[str], TargetProfile]) -> int:
    prof = load_profile(args.target)

    def _on_sha(sha: str) -> None:
        ns = argparse.Namespace(
            target=args.target,
            sha=sha,
            probes=args.probes,
            keep_sandbox=False,
            brief_patch=False,
            range=None,
            diff_only=False,
        )
        run_probe_command(ns, load_profile=load_profile)

    count = watch_target(
        prof,
        interval_s=args.interval,
        max_cycles=args.max_cycles,
        on_sha=_on_sha,
    )
    print(f"Watch complete: triggered {count} run(s).")
    return 0


def _cmd_schedule(args: argparse.Namespace) -> int:
    cmd = render_schtasks_command(
        args.target,
        probes=args.probes,
        schedule=args.schedule,
        start_time=args.time,
    )
    print(" ".join(cmd))
    return 0


def _cmd_budget_report(args: argparse.Namespace, *, load_profile: Callable[[str], TargetProfile]) -> int:
    prof = load_profile(args.target)
    with FindingsStore(prof.name) as store:
        summary = summarize_budget_history(store, last_n=args.last)
    print(f"Budget telemetry for '{prof.name}' (last {summary['runs_analyzed']} run(s)):")
    print(f"  wall_p95_s={summary['wall_p95_s']}s  wall_max_s={summary['wall_max_s']}s")
    if not summary["tiers"]:
        print("  No model telemetry receipts recorded yet.")
    else:
        for t_name, st in summary["tiers"].items():
            print(
                f"  - {t_name}: runs={st['runs']} calls(p50={st['calls_p50']}, p95={st['calls_p95']}, max={st['calls_max']}) "
                f"tokens(p50={st['tokens_p50']}, p95={st['tokens_p95']}, max={st['tokens_max']})"
            )
    if args.suggest:
        print("\nSuggested [budget] config:")
        print(suggest_budget_toml(summary), end="")
    return 0


def _cmd_triage(args: argparse.Namespace, *, load_profile: Callable[[str], TargetProfile]) -> int:
    prof = load_profile(args.target)
    run_id = f"triage_{uuid.uuid4().hex[:8]}"
    reason = str(args.reason or "cli_triage").strip()
    with FindingsStore(prof.name) as store:
        store.set_lifecycle(args.fingerprint, args.lifecycle, run_id, reason)
    print(f"Triaged {args.fingerprint} for '{prof.name}' -> lifecycle={args.lifecycle} ({reason})")
    return 0


def _cmd_ci_init(args: argparse.Namespace) -> int:
    default_path = Path(".github/workflows/testagent.yml") if args.provider == "github" else Path(".gitlab-ci.yml")
    out_path = Path(args.output) if args.output else default_path
    try:
        written = write_ci_template(
            args.provider,
            args.target,
            out_path,
            probes=args.probes,
            fail_on=args.fail_on,
            testagent_repo=getattr(args, "testagent_repo", None),
            overwrite=bool(args.overwrite),
        )
    except FileExistsError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(f"Wrote {args.provider} CI workflow for '{args.target}' -> {written}")
    return 0


def _cmd_ledger_list(args: argparse.Namespace, *, load_profile: Callable[[str], TargetProfile]) -> int:
    prof = load_profile(args.target)
    with FindingsStore(prof.name) as store:
        dead_ends = store.list_dead_ends() if args.kind in ("all", "dead-ends") else []
        invariants = store.list_invariants() if args.kind in ("all", "invariants") else []
    payload = {"target": prof.name, "dead_ends": dead_ends, "invariants": invariants}
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"Ledgers for '{prof.name}': dead_ends={len(dead_ends)}, invariants={len(invariants)}")
        for row in dead_ends:
            print(f"  [DE:{row['status']}] {row['finding_fingerprint']} hyp={row['hypothesis_hash'][:8]} tax={row['failure_taxonomy']}")
        for row in invariants:
            print(f"  [INV:{row['status']}] {row['invariant_id']} ({row['oracle_type']}) spec={row['spec_hash'][:8]}")
    return 0


def _cmd_ledger_prune(args: argparse.Namespace, *, load_profile: Callable[[str], TargetProfile]) -> int:
    prof = load_profile(args.target)
    with FindingsStore(prof.name) as store:
        res = store.prune_ledgers()
    if args.json:
        print(res.model_dump_json(indent=2))
    else:
        print(f"Pruned '{prof.name}': dead_ends={res.dead_ends_removed}, invariants={res.invariants_removed}")
    return 0


def _cmd_ledger_rebaseline(args: argparse.Namespace, *, load_profile: Callable[[str], TargetProfile]) -> int:
    prof = load_profile(args.target)
    with FindingsStore(prof.name) as store:
        row = store.rebaseline_invariant(
            invariant_id=args.id,
            new_spec_hash=args.spec_hash,
            new_sha=args.sha,
            confirmed_by=args.by,
        )
    print(f"Rebaselined {row['invariant_id']} for '{prof.name}' -> status={row['status']} sha={row['last_verified_sha']}")
    return 0


def _cmd_brief(args: argparse.Namespace, *, load_profile: Callable[[str], TargetProfile]) -> int:
    prof = load_profile(args.target)
    compare_doc: dict[str, Any] | None = None
    if args.compare:
        comp_path = Path(args.compare).resolve()
        if not comp_path.is_file():
            print(f"Compare file not found: {args.compare}", file=sys.stderr)
            return 2
        compare_doc = json.loads(comp_path.read_text(encoding="utf-8"))
    brief = build_comprehension_brief(prof.name, run_id=args.run_id, compare_doc=compare_doc)
    md_path = json_path = None
    if args.write:
        md_path, json_path = write_comprehension_brief(prof.name, brief)
    if args.json:
        payload = brief.model_dump(mode="json")
        if md_path is not None:
            payload["markdown_path"] = str(md_path)
            payload["json_path"] = str(json_path)
        print(json.dumps(payload, indent=2))
    else:
        print(render_comprehension_brief_markdown(brief))
        if md_path is not None:
            print(f"Written: {md_path} | {json_path}")
    return 0


def _cmd_advisor_analyze(args: argparse.Namespace, *, load_profile: Callable[[str], TargetProfile]) -> int:
    prof = load_profile(args.target)
    existing = load_standing_rules(prof.name)
    with FindingsStore(prof.name) as store:
        agg = collect_process_aggregates(store)
    report = analyze_process_history(agg, existing_rules=existing)
    if args.save and (report.proposed_rules or report.retirement_candidates):
        save_standing_rules(prof.name, [*existing, *report.proposed_rules])
    if args.json:
        print(report.model_dump_json(indent=2))
    else:
        print(f"Process Advisor ({prof.name}): status={report.status} completed_runs={report.completed_runs} proposed={len(report.proposed_rules)}")
    return 0


def _cmd_advisor_list(args: argparse.Namespace, *, load_profile: Callable[[str], TargetProfile]) -> int:
    prof = load_profile(args.target)
    rules = load_standing_rules(prof.name)
    if args.json:
        print(json.dumps([r.model_dump(mode="json") for r in rules], indent=2))
    else:
        for r in rules:
            print(f"  [{r.status}] {r.rule_id} ({r.category}): {r.action} hits={r.hits_since_approval}")
    return 0


def _cmd_advisor_replay(args: argparse.Namespace, *, load_profile: Callable[[str], TargetProfile]) -> int:
    prof = load_profile(args.target)
    try:
        reports = replay_standing_rules_for_target(prof.name, rule_id=args.id)
    except KeyError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps([rep.model_dump(mode="json") for rep in reports], indent=2))
    elif not reports:
        print(f"No standing rules persisted for target '{prof.name}'.")
    else:
        for rep in reports:
            status = "PASS" if rep.passed else f"REJECT({', '.join(rep.reasons)})"
            print(
                f"  [{status}] {rep.rule_id}: hits={rep.historical_true_hits} "
                f"fa={rep.historical_false_alarms} prec={rep.precision_proxy:.2f} "
                f"overhead={rep.estimated_escalation_overhead_rate:.2f} "
                f"fallback_runs={rep.context_fallback_runs}/{rep.total_runs}"
            )
    return 0 if all(rep.passed for rep in reports) else 1


def _cmd_advisor_status(args: argparse.Namespace, *, load_profile: Callable[[str], TargetProfile], approve: bool) -> int:
    prof = load_profile(args.target)
    try:
        rule = (
            approve_standing_rule(
                prof.name,
                args.id,
                force_override=bool(getattr(args, "force_override", False)),
                override_reason=str(getattr(args, "override_reason", "") or ""),
            )
            if approve
            else retire_standing_rule(prof.name, args.id)
        )
    except (ValueError, KeyError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    extra = f" (override={rule.override_reason})" if rule.approved_via_override else ""
    print(f"Standing rule {rule.rule_id} -> status={rule.status}{extra}")
    return 0


def register_ops_commands(
    sub: argparse._SubParsersAction[Any],
    *,
    load_profile: Callable[[str], TargetProfile],
) -> None:
    """Register `enqueue`, `watch`, `schedule`, `budget`, `triage`, `ledger`, `brief`, `advisor`, and `ci` CLI commands."""
    p_enq = sub.add_parser("enqueue", help="Enqueue a target commit SHA for watcher execution")
    p_enq.add_argument("--target", required=True)
    p_enq.add_argument("--sha", default=None)
    p_enq.add_argument("--reason", default="manual")
    p_enq.set_defaults(func=lambda args: _cmd_enqueue(args, load_profile=load_profile))

    p_watch = sub.add_parser("watch", help="Watch queued SHAs and read-only HEAD commits")
    p_watch.add_argument("--target", required=True)
    p_watch.add_argument("--interval", type=float, default=30.0)
    p_watch.add_argument("--max-cycles", type=int, default=None)
    p_watch.add_argument("--probes", default="test_suite,static_lint,guardrails")
    p_watch.set_defaults(func=lambda args: _cmd_watch(args, load_profile=load_profile))

    p_sch = sub.add_parser("schedule", help="Render Windows schtasks command for periodic TestAgent runs")
    p_sch.add_argument("--target", required=True)
    p_sch.add_argument("--probes", default="test_suite,static_lint,guardrails")
    p_sch.add_argument("--schedule", default="DAILY", choices=["DAILY", "WEEKLY"])
    p_sch.add_argument("--time", default="02:00")
    p_sch.set_defaults(func=_cmd_schedule)

    p_bud = sub.add_parser("budget", help="Inspect tier budget usage and suggest limits")
    bud_sub = p_bud.add_subparsers(dest="budget_cmd", required=True)
    p_bud_rep = bud_sub.add_parser("report", help="Summarize recent run resource usage")
    p_bud_rep.add_argument("--target", required=True)
    p_bud_rep.add_argument("--last", type=int, default=10)
    p_bud_rep.add_argument("--suggest", action="store_true")
    p_bud_rep.set_defaults(func=lambda args: _cmd_budget_report(args, load_profile=load_profile))

    p_tri = sub.add_parser("triage", help="Update finding triage lifecycle (e.g., wont_fix, verified_fixed)")
    p_tri.add_argument("--target", required=True)
    p_tri.add_argument("--fingerprint", required=True)
    p_tri.add_argument(
        "--lifecycle",
        required=True,
        choices=["new", "reported", "fix_claimed", "verified_fixed", "regressed", "wont_fix"],
    )
    p_tri.add_argument("--reason", default="")
    p_tri.set_defaults(func=lambda args: _cmd_triage(args, load_profile=load_profile))

    p_ci = sub.add_parser("ci", help="Generate CI/CD workflow templates with SARIF and Feature Map reporting")
    ci_sub = p_ci.add_subparsers(dest="ci_cmd", required=True)
    p_ci_init = ci_sub.add_parser("init", help="Write GitHub Actions or GitLab CI pipeline template")
    p_ci_init.add_argument("--provider", required=True, choices=["github", "gitlab"])
    p_ci_init.add_argument("--target", required=True)
    p_ci_init.add_argument("--output", default=None)
    p_ci_init.add_argument("--probes", default="test_suite,static_lint,guardrails,ui_smoke")
    p_ci_init.add_argument("--fail-on", default="high", choices=["critical", "high", "medium", "low"])
    p_ci_init.add_argument("--testagent-repo", default=None, help="External TestAgent git repo/slug for target-repo workflows")
    p_ci_init.add_argument("--overwrite", action="store_true")
    p_ci_init.set_defaults(func=_cmd_ci_init)

    p_led = sub.add_parser("ledger", help="Inspect, prune, or rebaseline zero-content dead-end and invariant ledgers")
    led_sub = p_led.add_subparsers(dest="ledger_cmd", required=True)

    p_led_list = led_sub.add_parser("list", help="List dead-end attempts and verified invariants")
    p_led_list.add_argument("--target", required=True)
    p_led_list.add_argument("--kind", default="all", choices=["all", "dead-ends", "invariants"])
    p_led_list.add_argument("--json", action="store_true")
    p_led_list.set_defaults(func=lambda args: _cmd_ledger_list(args, load_profile=load_profile))

    p_led_prune = led_sub.add_parser("prune", help="Remove expired/stale dead-ends and retired invariants")
    p_led_prune.add_argument("--target", required=True)
    p_led_prune.add_argument("--json", action="store_true")
    p_led_prune.set_defaults(func=lambda args: _cmd_ledger_prune(args, load_profile=load_profile))

    p_led_reb = led_sub.add_parser("rebaseline", help="Approve intentional evolution of a broken invariant")
    p_led_reb.add_argument("--target", required=True)
    p_led_reb.add_argument("--id", required=True)
    p_led_reb.add_argument("--spec-hash", required=True)
    p_led_reb.add_argument("--sha", required=True)
    p_led_reb.add_argument("--by", default="operator")
    p_led_reb.set_defaults(func=lambda args: _cmd_ledger_rebaseline(args, load_profile=load_profile))

    p_brief = sub.add_parser("brief", help="Render 1-page deterministic Human Comprehension Brief")
    p_brief.add_argument("--target", required=True)
    p_brief.add_argument("--run-id", default=None)
    p_brief.add_argument("--compare", default=None, help="Optional bench compare JSON diff path")
    p_brief.add_argument("--json", action="store_true")
    p_brief.add_argument("--write", action="store_true", help="Save brief files under TESTAGENT_HOME/<target>/reports/")
    p_brief.set_defaults(func=lambda args: _cmd_brief(args, load_profile=load_profile))

    p_adv = sub.add_parser("advisor", help="Run read-only Process Advisor or manage Standing Verification Rules")
    adv_sub = p_adv.add_subparsers(dest="advisor_cmd", required=True)
    p_adv_an = adv_sub.add_parser("analyze", help="Analyze cross-run store aggregates")
    p_adv_an.add_argument("--target", required=True)
    p_adv_an.add_argument("--save", action="store_true")
    p_adv_an.add_argument("--json", action="store_true")
    p_adv_an.set_defaults(func=lambda args: _cmd_advisor_analyze(args, load_profile=load_profile))
    p_adv_ls = adv_sub.add_parser("list", help="List persisted Standing Verification Rules")
    p_adv_ls.add_argument("--target", required=True)
    p_adv_ls.add_argument("--json", action="store_true")
    p_adv_ls.set_defaults(func=lambda args: _cmd_advisor_list(args, load_profile=load_profile))
    p_adv_rep = adv_sub.add_parser("replay", help="Run zero-cost offline replay on Standing Verification Rules")
    p_adv_rep.add_argument("--target", required=True)
    p_adv_rep.add_argument("--id", default=None, help="Optional specific rule_id to replay")
    p_adv_rep.add_argument("--json", action="store_true")
    p_adv_rep.set_defaults(func=lambda args: _cmd_advisor_replay(args, load_profile=load_profile))
    p_adv_app = adv_sub.add_parser("approve", help="Approve a proposed Standing Verification Rule")
    p_adv_app.add_argument("--target", required=True)
    p_adv_app.add_argument("--id", required=True)
    p_adv_app.add_argument("--force-override", action="store_true", help="Bypass failed replay gate with audit record")
    p_adv_app.add_argument("--override-reason", default="", help="Reason recorded when --force-override is used")
    p_adv_app.set_defaults(func=lambda args: _cmd_advisor_status(args, load_profile=load_profile, approve=True))
    p_adv_ret = adv_sub.add_parser("retire", help="Retire an obsolete Standing Verification Rule")
    p_adv_ret.add_argument("--target", required=True)
    p_adv_ret.add_argument("--id", required=True)
    p_adv_ret.set_defaults(func=lambda args: _cmd_advisor_status(args, load_profile=load_profile, approve=False))
