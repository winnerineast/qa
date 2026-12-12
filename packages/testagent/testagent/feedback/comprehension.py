"""Deterministic 1-page Human Comprehension Brief aggregating deltas, ledgers, and decisions (v1.3 P1, FR6)."""

from __future__ import annotations

import json
import tomllib
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from testagent.arch.analyzer import load_arch_map
from testagent.paths import get_target_dir
from testagent.store import FindingsStore
from testagent.targets.triage import load_triage_profile

DecisionKind = Literal[
    "confirm_triage",
    "resolve_broken_invariant",
    "inspect_bench_regression",
    "fix_critical_or_high_finding",
    "resolve_fr_coupling",
    "review_standing_rule",
]


class HumanDecisionItem(BaseModel):
    """Single actionable item requiring explicit human sign-off or intervention."""

    model_config = ConfigDict(extra="forbid")

    priority: int = 1
    kind: DecisionKind
    ref_id: str
    summary: str
    suggested_command: str


_DECISION_KIND_ORDER: dict[DecisionKind, int] = {
    "resolve_broken_invariant": 0,
    "inspect_bench_regression": 1,
    "fix_critical_or_high_finding": 2,
    "resolve_fr_coupling": 3,
    "confirm_triage": 4,
    "review_standing_rule": 5,
}


def compute_regret_priority(
    *,
    is_broken_invariant: bool = False,
    is_bench_regression: bool = False,
    is_new_in_run: bool = False,
    is_mastered: bool = False,
) -> int:
    """Compute unified `Priority = Δ_hurt + Δ_gap` triage score (`2` hurt, `1` gap, `0` mastered)."""
    if is_broken_invariant or is_bench_regression or is_new_in_run:
        return 2
    if is_mastered:
        return 0
    return 1


class ComprehensionBrief(BaseModel):
    """Bounded 1-page zero-content brief compressing engineering & bench state for human review."""

    model_config = ConfigDict(extra="forbid")

    schema_version: int = 1
    target: str
    run_id: str | None = None
    target_sha: str | None = None
    generated_at: str

    # Section 1: Scope & Architectural Delta
    rigor: str = "unconfirmed"
    traits: list[str] = Field(default_factory=list)
    triage_status: str = "missing"
    arch_summary: dict[str, Any] = Field(default_factory=dict)

    # Section 2: Invariant Ledger Status
    invariants_active: int = 0
    invariants_broken: list[str] = Field(default_factory=list)
    invariants_rebaselined: list[str] = Field(default_factory=list)
    invariants_overflow_count: int = 0

    # Section 3: Benchmark & Group Delta
    bench_spec_hash: str | None = None
    bench_group_deltas: list[dict[str, Any]] = Field(default_factory=list)
    bench_telemetry_deltas: dict[str, Any] = Field(default_factory=dict)
    regressed_case_ids: list[str] = Field(default_factory=list)
    regressed_overflow_count: int = 0

    # Section 4: Dead-End Warnings Hit & Causal Drift
    dead_end_active_count: int = 0
    dead_end_stale_count: int = 0
    dead_end_warnings: list[dict[str, str]] = Field(default_factory=list)
    causal_drift: dict[str, int] = Field(default_factory=dict)

    # Section 5: Explicit Human Decision Checklist & Directional Regret Queue
    needs_human_decision: list[HumanDecisionItem] = Field(default_factory=list)
    regret_queue: list[dict[str, Any]] = Field(default_factory=list)


def _bound_items(items: list[Any], limit: int) -> tuple[list[Any], int]:
    cap = max(1, int(limit))
    if len(items) <= cap:
        return items, 0
    return items[:cap], len(items) - cap


def _load_proposed_rule_ids(target: str) -> list[str]:
    rules_path = get_target_dir(target) / "standing_rules.toml"
    if not rules_path.is_file():
        return []
    data = tomllib.loads(rules_path.read_text(encoding="utf-8"))
    rows = data.get("rules") or []
    return [str(r.get("rule_id") or "") for r in rows if isinstance(r, dict) and r.get("status") == "proposed"]


def _extract_bench_section(
    compare_doc: Mapping[str, Any] | None,
    max_items: int,
) -> tuple[str | None, list[dict[str, Any]], dict[str, Any], list[str], int]:
    if not compare_doc:
        return None, [], {}, [], 0
    spec_hash = str(compare_doc.get("spec_hash") or "") or None
    group_rows: list[dict[str, Any]] = []
    telemetry: dict[str, Any] = {}
    for comp in compare_doc.get("comparisons") or []:
        ds = str(comp.get("dataset") or "")
        pair = f"{comp.get('baseline_arm', '')}->{comp.get('candidate_arm', '')}"
        ov = comp.get("overall") or {}
        group_rows.append(
            {
                "dataset": ds,
                "pair": pair,
                "group": "__overall__",
                "delta": float(ov.get("delta", 0.0)),
                "ci_low": float(ov.get("ci_low", 0.0)),
                "ci_high": float(ov.get("ci_high", 0.0)),
                "regressed": int(ov.get("regressed", 0)),
            }
        )
        for grp_name, gm in sorted((comp.get("by_group") or {}).items()):
            group_rows.append(
                {
                    "dataset": ds,
                    "pair": pair,
                    "group": str(grp_name),
                    "delta": float(gm.get("delta", 0.0)),
                    "ci_low": float(gm.get("ci_low", 0.0)),
                    "ci_high": float(gm.get("ci_high", 0.0)),
                    "regressed": int(gm.get("regressed", 0)),
                }
            )
        if not telemetry and isinstance(comp.get("telemetry"), Mapping):
            telemetry = {
                k: v for k, v in comp["telemetry"].items() if isinstance(v, Mapping) and v.get("delta") is not None
            }

    raw_reg = [str(r.get("case_id") or "") for r in (compare_doc.get("regressed_cases") or []) if r.get("case_id")]
    bounded_reg, reg_overflow = _bound_items(raw_reg, max_items)
    return spec_hash, group_rows, telemetry, bounded_reg, reg_overflow


def build_comprehension_brief(
    target: str,
    *,
    run_id: str | None = None,
    compare_doc: Mapping[str, Any] | None = None,
    max_items_per_list: int = 20,
) -> ComprehensionBrief:
    """Build a bounded zero-content ComprehensionBrief strictly from TESTAGENT_HOME state."""
    triage_prof = load_triage_profile(target)
    rigor = triage_prof.rigor if triage_prof is not None else "unconfirmed"
    traits = list(triage_prof.traits) if triage_prof is not None else []
    triage_status = triage_prof.triage_status if triage_prof is not None else "unconfirmed_default"

    eff_compare_doc: Mapping[str, Any] | None = compare_doc
    if eff_compare_doc is None:
        latest_cmp = get_target_dir(target) / "latest_bench_compare.json"
        if latest_cmp.is_file():
            eff_compare_doc = json.loads(latest_cmp.read_text(encoding="utf-8"))

    spec_hash, group_rows, telemetry_deltas, reg_ids, reg_overflow = _extract_bench_section(
        eff_compare_doc, max_items_per_list
    )

    arch_map = load_arch_map(target)
    arch_summary: dict[str, Any] = {}
    if arch_map is not None:
        m = arch_map.metrics
        arch_summary = {
            "total_modules": m.total_modules,
            "cycle_count": m.cycle_count,
            "layer_violations": m.layer_violations,
            "entropy_score": m.entropy_score,
            "fr_status": arch_map.fr_matrix.status if arch_map.fr_matrix else "none",
            "fr_coupled_groups": m.fr_coupled_groups,
            "fr_upper_violations": m.fr_upper_violations,
        }

    with FindingsStore(target) as store:
        runs = store.list_runs(limit=20)
        selected_idx = next(
            (i for i, r in enumerate(runs) if run_id and r["run_id"] == run_id),
            0 if runs else None,
        )
        selected_run = runs[selected_idx] if selected_idx is not None else None
        eff_run_id = selected_run["run_id"] if selected_run else run_id
        target_sha = selected_run["target_sha"] if selected_run else None
        has_prior_completed = (
            any(r.get("status") == "completed" for r in runs[selected_idx + 1 :])
            if selected_idx is not None
            else False
        )

        baseline_arch = store.last_arch_baseline()
        if baseline_arch and "entropy_score" in arch_summary:
            arch_summary["baseline_entropy_score"] = int(baseline_arch["entropy_score"])
            arch_summary["entropy_delta"] = int(arch_summary["entropy_score"]) - int(baseline_arch["entropy_score"])

        invariants = store.list_invariants(limit=200)
        dead_ends = store.list_dead_ends(limit=200)
        recent_causal = store.list_causal_memory(limit=20)
        current_model_id: str | None = next(
            (str(c["model_id"]) for c in recent_causal if str(c.get("model_id") or "") not in ("", "unknown")),
            None,
        )
        if current_model_id is None and eff_run_id:
            recent_receipts = store.list_receipts_for_runs([eff_run_id])
            current_model_id = next(
                (str(rec["model"]) for rec in reversed(recent_receipts) if str(rec.get("model") or "")),
                None,
            )
        causal_drift = store.detect_causal_provenance_drift(
            current_model_id=current_model_id,
            current_bench_spec_hash=spec_hash,
        )
        open_findings = sorted(
            [
                f
                for f in store.list_findings(limit=200)
                if f["severity"] in ("critical", "high") and f["lifecycle"] not in ("wont_fix", "verified_fixed")
            ],
            key=lambda f: (
                0 if (has_prior_completed and eff_run_id and f.get("first_seen_run") == eff_run_id) else 1,
                0 if f["severity"] == "critical" else 1,
                str(f["fingerprint"]),
            ),
        )

    active_inv = [r for r in invariants if r["status"] == "active"]
    broken_inv_all = [str(r["invariant_id"]) for r in invariants if r["status"] == "invariant_broken_needs_decision"]
    reb_inv_all = [str(r["invariant_id"]) for r in invariants if r["status"] == "rebaselined" or r["confirmed_by"] != "auto"]
    broken_inv, broken_ov = _bound_items(broken_inv_all, max_items_per_list)
    rebaselined_inv, _ = _bound_items(reb_inv_all, max_items_per_list)

    de_active = [r for r in dead_ends if r["status"] == "active"]
    de_stale = [r for r in dead_ends if r["status"] == "stale_context"]
    de_warnings, _ = _bound_items(
        [
            {
                "fingerprint": str(r["finding_fingerprint"]),
                "hypothesis_hash": str(r["hypothesis_hash"])[:8],
                "taxonomy": str(r["failure_taxonomy"]),
                "status": str(r["status"]),
            }
            for r in dead_ends
        ],
        max_items_per_list,
    )

    decisions: list[HumanDecisionItem] = []
    if triage_status != "confirmed":
        decisions.append(
            HumanDecisionItem(
                priority=compute_regret_priority(),
                kind="confirm_triage",
                ref_id=target,
                summary=f"Triage status is '{triage_status}' (rigor={rigor}). Confirm project policy.",
                suggested_command=f"testagent plan {target} --confirm",
            )
        )
    for inv_id in broken_inv:
        decisions.append(
            HumanDecisionItem(
                priority=compute_regret_priority(is_broken_invariant=True),
                kind="resolve_broken_invariant",
                ref_id=inv_id,
                summary=f"Verified invariant '{inv_id}' failed: fix regression or confirm spec evolution.",
                suggested_command=f"testagent ledger rebaseline --target {target} --id {inv_id} --spec-hash <sha> --sha <commit>",
            )
        )
    if reg_ids or any(g["group"] != "__overall__" and g["delta"] < 0 for g in group_rows):
        decisions.append(
            HumanDecisionItem(
                priority=compute_regret_priority(is_bench_regression=True),
                kind="inspect_bench_regression",
                ref_id=spec_hash or "bench_compare",
                summary=f"Benchmark compare surfaced {len(reg_ids) + reg_overflow} regressed case(s).",
                suggested_command="testagent bench compare <baseline.json> <candidate.json>",
            )
        )
    if arch_summary.get("fr_coupled_groups", 0) > 0:
        decisions.append(
            HumanDecisionItem(
                priority=compute_regret_priority(),
                kind="resolve_fr_coupling",
                ref_id=target,
                summary=f"FR-DP matrix has {arch_summary['fr_coupled_groups']} coupled group(s).",
                suggested_command=f"testagent arch plan --target {target}",
            )
        )
    for f_row in open_findings[:5]:
        fp = str(f_row["fingerprint"])
        is_new_reg = bool(has_prior_completed and eff_run_id and f_row.get("first_seen_run") == eff_run_id)
        decisions.append(
            HumanDecisionItem(
                priority=compute_regret_priority(is_new_in_run=is_new_reg),
                kind="fix_critical_or_high_finding",
                ref_id=fp,
                summary=f"[{str(f_row['severity']).upper()}] Open {f_row['category']} finding ({fp}).",
                suggested_command=f'testagent triage --target {target} --fingerprint {fp} --lifecycle wont_fix --reason "accepted"',
            )
        )
    for rule_id in [rid for rid in _load_proposed_rule_ids(target) if rid][:5]:
        decisions.append(
            HumanDecisionItem(
                priority=compute_regret_priority(),
                kind="review_standing_rule",
                ref_id=rule_id,
                summary=f"Standing Verification Rule '{rule_id}' awaits human approval.",
                suggested_command=f"testagent advisor approve --target {target} --id {rule_id}",
            )
        )

    decisions.sort(key=lambda d: (-d.priority, _DECISION_KIND_ORDER.get(d.kind, 9)))
    regret_queue = [
        {
            "priority": d.priority,
            "kind": d.kind,
            "ref_id": d.ref_id,
            "delta_hurt": 1 if d.priority == 2 else 0,
            "delta_gap": 1 if d.priority == 1 else 0,
        }
        for d in decisions[:max_items_per_list]
    ]

    return ComprehensionBrief(
        target=target,
        run_id=eff_run_id,
        target_sha=target_sha,
        generated_at=datetime.now(UTC).isoformat(),
        rigor=rigor,
        traits=traits,
        triage_status=triage_status,
        arch_summary=arch_summary,
        invariants_active=len(active_inv),
        invariants_broken=broken_inv,
        invariants_rebaselined=rebaselined_inv,
        invariants_overflow_count=broken_ov,
        bench_spec_hash=spec_hash,
        bench_group_deltas=group_rows,
        bench_telemetry_deltas=telemetry_deltas,
        regressed_case_ids=reg_ids,
        regressed_overflow_count=reg_overflow,
        dead_end_active_count=len(de_active),
        dead_end_stale_count=len(de_stale),
        dead_end_warnings=de_warnings,
        causal_drift=causal_drift,
        needs_human_decision=decisions,
        regret_queue=regret_queue,
    )


def render_comprehension_brief_markdown(brief: ComprehensionBrief) -> str:
    """Render ComprehensionBrief as a compact, fixed 5-section 1-page Markdown brief."""
    traits_str = ", ".join(f"+{t}" for t in brief.traits) if brief.traits else "none"
    lines = [
        f"# Human Comprehension Brief — `{brief.target}`",
        "",
        f"- Run: `{brief.run_id or 'none'}` | Commit: `{brief.target_sha or 'n/a'}` | Triage: `{brief.rigor}` + `[{traits_str}]` (`{brief.triage_status}`)",
        "",
        "## 1. Scope & Architectural Delta",
    ]
    if brief.arch_summary:
        a = brief.arch_summary
        delta_txt = f" (delta={a['entropy_delta']:+d})" if "entropy_delta" in a else ""
        lines.append(
            f"- Modules: `{a.get('total_modules', 0)}` | Cycles: `{a.get('cycle_count', 0)}` | "
            f"Layer violations: `{a.get('layer_violations', 0)}` | Entropy: `{a.get('entropy_score', 0)}`{delta_txt} | "
            f"FR-DP: `{a.get('fr_status', 'none')}`"
        )
    else:
        lines.append("- No persisted ArchMap baseline for this target yet.")

    lines.extend(["", "## 2. Invariant Ledger Status"])
    lines.append(
        f"- Active: `{brief.invariants_active}` | Broken (needs decision): `{len(brief.invariants_broken) + brief.invariants_overflow_count}` | "
        f"Rebaselined: `{len(brief.invariants_rebaselined)}`"
    )
    if brief.invariants_broken:
        lines.append(f"- Broken IDs: {', '.join(f'`{i}`' for i in brief.invariants_broken)}")

    lines.extend(["", "## 3. Benchmark & Group Delta"])
    if brief.bench_group_deltas:
        lines.append(f"- Spec hash: `{brief.bench_spec_hash}`")
        for g in brief.bench_group_deltas:
            lines.append(
                f"  - `{g['dataset']}` [{g['pair']}] `{g['group']}`: delta `{g['delta']:+.3f}` "
                f"(95% CI [{g['ci_low']:+.3f}, {g['ci_high']:+.3f}], regressed={g['regressed']})"
            )
        if brief.regressed_case_ids:
            more = f" (+{brief.regressed_overflow_count} more)" if brief.regressed_overflow_count else ""
            lines.append(f"- Regressed case_ids: {', '.join(f'`{c}`' for c in brief.regressed_case_ids)}{more}")
    else:
        lines.append("- No `bench compare` document supplied.")

    lines.extend(["", "## 4. Dead-End Warnings Hit"])
    lines.append(f"- Active dead-ends: `{brief.dead_end_active_count}` | Stale context: `{brief.dead_end_stale_count}`")
    if brief.causal_drift.get("cross_model_unverified", 0) or brief.causal_drift.get("cross_bench_unverified", 0):
        lines.append(
            f"- Causal drift: cross_model=`{brief.causal_drift.get('cross_model_unverified', 0)}` | "
            f"cross_bench=`{brief.causal_drift.get('cross_bench_unverified', 0)}` "
            f"(of `{brief.causal_drift.get('total', 0)}` entries)"
        )
    for w in brief.dead_end_warnings:
        lines.append(f"  - `{w['fingerprint']}` hyp=`{w['hypothesis_hash']}` (`{w['taxonomy']}`, `{w['status']}`)")

    lines.extend(["", "## 5. Needs Human Decision"])
    if brief.needs_human_decision:
        for idx, item in enumerate(brief.needs_human_decision, start=1):
            lines.append(f"{idx}. **[P{item.priority} {item.kind}]** {item.summary} (`{item.suggested_command}`)")
    else:
        lines.append("- None. All automated gates and invariants are clean.")
    lines.append("")
    return "\n".join(lines)


def write_comprehension_brief(target: str, brief: ComprehensionBrief) -> tuple[Path, Path]:
    """Write `comprehension_brief.md` and `comprehension_brief.json` strictly under `TESTAGENT_HOME`."""
    tag = brief.run_id or "latest"
    out_dir = get_target_dir(target) / "reports" / tag
    out_dir.mkdir(parents=True, exist_ok=True)
    md_path = out_dir / "comprehension_brief.md"
    json_path = out_dir / "comprehension_brief.json"
    md_path.write_text(render_comprehension_brief_markdown(brief), encoding="utf-8")
    json_path.write_text(brief.model_dump_json(indent=2), encoding="utf-8")
    return md_path, json_path
