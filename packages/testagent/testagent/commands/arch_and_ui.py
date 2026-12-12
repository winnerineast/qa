"""Architecture governance and UI Feature Map CLI subcommands."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from testagent.arch import (
    build_arch_map,
    infer_initial_arch_rules,
    load_arch_map,
    load_effective_arch_config,
    load_latest_refactor_plan,
    render_arch_map_mermaid,
    render_arch_toml,
    render_fr_matrix_ascii,
    save_arch_map,
    verify_refactor_in_sandbox,
)
from testagent.contracts import TargetProfile
from testagent.paths import get_target_dir
from testagent.repo_reader import resolve_ref
from testagent.store import FindingsStore
from testagent.ui import compute_coverage, load_feature_map, render_feature_map_mermaid


def _cmd_ui_map(args: argparse.Namespace) -> int:
    fm = load_feature_map(args.target)
    if fm is None:
        print(f"No FeatureMap found for target '{args.target}'. Run `ui_smoke` or `ui_user_sim` first.", file=sys.stderr)
        return 1
    cov = compute_coverage(fm)
    print(f"FeatureMap for '{fm.target}' (v{fm.version}):")
    print(f"  States: {cov.total_states} | Edges: {cov.total_edges}")
    print(
        f"  Verified={cov.verified_edges} Failed={cov.failed_edges} "
        f"Regressed={cov.regressed_edges} Untested={cov.untested_edges}"
    )
    print(f"  Coverage: state={cov.state_coverage:.1%} edge={cov.edge_coverage:.1%}")
    if args.mermaid:
        print("\n```mermaid")
        print(render_feature_map_mermaid(fm))
        print("```")
    return 0


def _cmd_ui_approve_baseline(args: argparse.Namespace, *, load_profile: Callable[[str], TargetProfile]) -> int:
    prof = load_profile(args.target)
    route_filter = args.route
    if route_filter and not route_filter.startswith("/"):
        route_filter = f"/{route_filter}"

    approved = 0
    with FindingsStore(prof.name) as store:
        for run_row in store.list_runs(limit=20):
            rpt_path = get_target_dir(prof.name) / "runs" / str(run_row["run_id"]) / "report.json"
            if not rpt_path.is_file():
                continue
            doc = json.loads(rpt_path.read_text(encoding="utf-8"))
            caps: list[dict[str, str]] = []
            for out in doc.get("outcomes") or []:
                if isinstance(out, dict) and out.get("probe") == "ui_smoke":
                    for item in (out.get("summary") or {}).get("captured_screenshots") or []:
                        if isinstance(item, dict):
                            caps.append(item)
            if not caps:
                continue
            sha = str(args.sha or run_row.get("target_sha") or "approved")
            for item in caps:
                rt = str(item.get("route") or "/")
                if route_filter and rt != route_filter:
                    continue
                shot_p = Path(str(item.get("path") or ""))
                if not shot_p.is_file():
                    continue
                store.record_ui_baseline(
                    sha=sha,
                    route=rt,
                    viewport=str(item.get("viewport") or "desktop"),
                    screenshot_path=str(shot_p),
                    pixel_sha256_16=str(item.get("pixel_sha256_16") or ""),
                )
                approved += 1
            break

    if approved == 0:
        print(f"No UI screenshots found to approve for '{prof.name}'.", file=sys.stderr)
        return 1
    print(f"Approved {approved} UI baseline screenshot(s) for '{prof.name}'.")
    return 0


def _cmd_arch_map(args: argparse.Namespace, *, load_profile: Callable[[str], TargetProfile]) -> int:
    prof = load_profile(args.target)
    arch_map = load_arch_map(prof.name)
    if arch_map is None or getattr(args, "refresh", False):
        repo_path = Path(prof.repo)
        cfg, _ = load_effective_arch_config(prof, repo_path)
        sha = resolve_ref(repo_path, prof.default_ref or "HEAD")
        arch_map, _meta = build_arch_map(
            repo_path,
            target=prof.name,
            target_sha=sha,
            config=cfg,
            extra_exclude_globs=list(prof.files.ignore_review),
        )
        save_arch_map(arch_map)

    m = arch_map.metrics
    print(f"Target:   {arch_map.target}")
    print(f"Modules:  {m.total_modules} (internal_edges={m.total_internal_edges})")
    print(
        f"Entropy:  {m.entropy_score} "
        f"(cycles={m.cycle_count}, layer_violations={m.layer_violations}, "
        f"duplicates={m.duplicate_clusters}, temporal_couplings={m.temporal_couplings}, "
        f"ssot_drifts={m.ssot_drifts}, god={m.god_modules}, dead={m.dead_modules}, shallow={m.shallow_modules}, "
        f"fr_coupled={m.fr_coupled_groups}, fr_upper={m.fr_upper_violations}, fr_unmapped={m.fr_unmapped})"
    )
    if getattr(args, "fr_matrix", False):
        print()
        if arch_map.fr_matrix is not None:
            print(render_fr_matrix_ascii(arch_map.fr_matrix))
        else:
            print("(no [[functional_requirements]] configured in [arch] or testagent.arch.toml)")
    if args.mermaid:
        print()
        print("```mermaid")
        print(render_arch_map_mermaid(arch_map))
        print("```")
    return 0


def _cmd_arch_init_rules(args: argparse.Namespace, *, load_profile: Callable[[str], TargetProfile]) -> int:
    prof = load_profile(args.target)
    arch_map = load_arch_map(prof.name)
    if arch_map is None:
        repo_path = Path(prof.repo)
        sha = resolve_ref(repo_path, prof.default_ref or "HEAD")
        arch_map, _ = build_arch_map(
            repo_path,
            target=prof.name,
            target_sha=sha,
            config=prof.arch,
            extra_exclude_globs=list(prof.files.ignore_review),
        )
    toml_txt = render_arch_toml(infer_initial_arch_rules(arch_map, with_fr=bool(args.with_fr)))
    if args.output:
        out_p = Path(args.output)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(toml_txt, encoding="utf-8")
        print(f"Wrote inferred architecture rules for '{prof.name}' -> {out_p}")
    else:
        print(toml_txt, end="")
    return 0


def _cmd_arch_plan(args: argparse.Namespace, *, load_profile: Callable[[str], TargetProfile]) -> int:
    prof = load_profile(args.target)
    tasks = load_latest_refactor_plan(prof.name)
    if args.json:
        print(json.dumps([t.model_dump(mode="python") for t in tasks], indent=2))
        return 0
    if not tasks:
        print(f"No refactor tasks recorded for '{prof.name}'.")
        return 0
    print(f"Refactor Task Pool for '{prof.name}' ({len(tasks)} task(s)):")
    for t in tasks:
        mods = ", ".join(t.target_modules) or "-"
        callers = ", ".join(t.callers) or "none"
        tests_s = ", ".join(t.baseline_tests) or "none"
        human = " [NEEDS_HUMAN_DECISION]" if t.needs_human_decision else ""
        print(f"  [{t.priority}] {t.rule_id} ({t.task_id}){human}: {t.title}")
        print(f"      targets={mods} | callers={callers} | baseline_tests={tests_s}")
        if t.recommended_option:
            print(f"      recommended={t.recommended_option}")
    return 0


def _cmd_arch_verify_refactor(args: argparse.Namespace, *, load_profile: Callable[[str], TargetProfile]) -> int:
    prof = load_profile(args.target)
    res = verify_refactor_in_sandbox(
        prof,
        sha=args.sha,
        expect_deleted=args.expect_deleted or (),
        run_tests=not bool(args.skip_tests),
    )
    print(json.dumps(res, indent=2))
    return 0 if res["passed"] else 1


def register_arch_and_ui_commands(
    sub: argparse._SubParsersAction[Any],
    *,
    load_profile: Callable[[str], TargetProfile],
) -> None:
    """Register `ui` and `arch` CLI subcommand groups."""
    p_ui = sub.add_parser("ui", help="Inspect UI Feature Maps and UI artifacts")
    ui_sub = p_ui.add_subparsers(dest="ui_cmd", required=True)
    p_ui_map = ui_sub.add_parser("map", help="Show persisted UI Feature Map coverage and Mermaid graph")
    p_ui_map.add_argument("--target", required=True)
    p_ui_map.add_argument("--mermaid", action="store_true")
    p_ui_map.set_defaults(func=_cmd_ui_map)

    p_ui_app = ui_sub.add_parser("approve-baseline", help="Promote latest captured UI screenshots to approved baselines")
    p_ui_app.add_argument("--target", required=True)
    p_ui_app.add_argument("--route", default=None)
    p_ui_app.add_argument("--sha", default=None)
    p_ui_app.set_defaults(func=lambda args: _cmd_ui_approve_baseline(args, load_profile=load_profile))

    p_arch = sub.add_parser("arch", help="Inspect ArchMap, infer enforceable rules, or verify refactors")
    arch_sub = p_arch.add_subparsers(dest="arch_cmd", required=True)
    p_arch_map = arch_sub.add_parser("map", help="Show persisted ArchMap entropy summary and optional Mermaid graph")
    p_arch_map.add_argument("--target", required=True)
    p_arch_map.add_argument("--mermaid", action="store_true")
    p_arch_map.add_argument("--fr-matrix", action="store_true", dest="fr_matrix")
    p_arch_map.add_argument("--refresh", action="store_true")
    p_arch_map.set_defaults(func=lambda args: _cmd_arch_map(args, load_profile=load_profile))

    p_arch_rules = arch_sub.add_parser("init-rules", help="Infer starter [arch] / testagent.arch.toml rules")
    p_arch_rules.add_argument("--target", required=True)
    p_arch_rules.add_argument("--output", default=None)
    p_arch_rules.add_argument(
        "--with-fr",
        action="store_true",
        dest="with_fr",
        help="Also infer starter Axiomatic Design FR-DP lower-triangular rules",
    )
    p_arch_rules.set_defaults(func=lambda args: _cmd_arch_init_rules(args, load_profile=load_profile))

    p_arch_plan = arch_sub.add_parser("plan", help="Show prioritized architecture refactor task pool")
    p_arch_plan.add_argument("--target", required=True)
    p_arch_plan.add_argument("--json", action="store_true")
    p_arch_plan.set_defaults(func=lambda args: _cmd_arch_plan(args, load_profile=load_profile))

    p_arch_vref = arch_sub.add_parser("verify-refactor", help="Independently verify refactor deletions, entropy, and suite in sandbox")
    p_arch_vref.add_argument("--target", required=True)
    p_arch_vref.add_argument("--sha", default=None)
    p_arch_vref.add_argument("--expect-deleted", action="append", default=[])
    p_arch_vref.add_argument("--skip-tests", action="store_true")
    p_arch_vref.set_defaults(func=lambda args: _cmd_arch_verify_refactor(args, load_profile=load_profile))
