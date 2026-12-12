"""Paired A/B scorecard comparator and Soft-HURT / L2 / noise-band gates."""

from __future__ import annotations

import hashlib
import json
import statistics
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from testagent.bench.stats import mcnemar_exact_two_sided, paired_bootstrap_ci, percentile

CompareGateMode = Literal["none", "soft_hurt", "strict_non_regression"]
_VERDICT_PRECEDENCE = (
    "reject_control_group",
    "reject_soft_hurt",
    "reject_cost_budget",
    "reject_noise_band",
)


@dataclass(frozen=True)
class CompareGateConfig:
    """Comparison-time promotion gate settings (never folded into BenchSpec.spec_hash)."""

    mode: CompareGateMode = "none"
    noise_floor: float = 0.0
    control_groups: tuple[str, ...] = ()
    token_budget_base: float | None = None
    token_budget_slope: float | None = None
    latency_p95_budget_base_ms: float | None = None
    latency_p95_budget_slope_ms: float | None = None


def _parse_gate_mode(raw: object) -> CompareGateMode:
    val = str(raw if raw is not None else "none")
    if val == "soft_hurt":
        return "soft_hurt"
    if val == "strict_non_regression":
        return "strict_non_regression"
    if val == "none":
        return "none"
    raise CompareError(f"Unsupported gate_mode: {val!r}")


def compare_gate_config_from_spec(spec: Any) -> CompareGateConfig:
    """Build CompareGateConfig from a parsed BenchSpec's optional `[compare_gate]` table."""
    raw = getattr(spec, "compare_gate", None) or {}
    return CompareGateConfig(
        mode=_parse_gate_mode(raw.get("mode", "none")),
        noise_floor=float(raw.get("noise_floor", 0.0)),
        control_groups=tuple(str(g) for g in (raw.get("control_groups") or ())),
        token_budget_base=raw.get("token_budget_base"),
        token_budget_slope=raw.get("token_budget_slope"),
        latency_p95_budget_base_ms=raw.get("latency_p95_budget_base_ms"),
        latency_p95_budget_slope_ms=raw.get("latency_p95_budget_slope_ms"),
    )


def resolve_compare_gate_config(
    *,
    spec_path: Path | None = None,
    gate_mode: str | None = None,
    noise_floor: float | None = None,
    control_groups: Sequence[str] | str | None = None,
    token_budget_base: float | None = None,
    token_budget_slope: float | None = None,
    latency_p95_budget_base_ms: float | None = None,
    latency_p95_budget_slope_ms: float | None = None,
) -> CompareGateConfig:
    """Resolve CompareGateConfig from optional `[compare_gate]` spec defaults plus explicit CLI/MCP overrides."""
    base = CompareGateConfig()
    if spec_path is not None:
        from testagent.bench.spec import load_spec

        base = compare_gate_config_from_spec(load_spec(spec_path))

    mode = _parse_gate_mode(gate_mode) if gate_mode is not None else base.mode

    if control_groups is None:
        resolved_groups = base.control_groups
    elif isinstance(control_groups, str):
        resolved_groups = tuple(g.strip() for g in control_groups.split(",") if g.strip())
    else:
        resolved_groups = tuple(str(g).strip() for g in control_groups if str(g).strip())

    return CompareGateConfig(
        mode=mode,
        noise_floor=float(noise_floor) if noise_floor is not None else base.noise_floor,
        control_groups=resolved_groups,
        token_budget_base=token_budget_base if token_budget_base is not None else base.token_budget_base,
        token_budget_slope=token_budget_slope if token_budget_slope is not None else base.token_budget_slope,
        latency_p95_budget_base_ms=(
            latency_p95_budget_base_ms
            if latency_p95_budget_base_ms is not None
            else base.latency_p95_budget_base_ms
        ),
        latency_p95_budget_slope_ms=(
            latency_p95_budget_slope_ms
            if latency_p95_budget_slope_ms is not None
            else base.latency_p95_budget_slope_ms
        ),
    )


class CompareError(ValueError):
    """Raised when two benchmark result documents cannot be cleanly compared."""


def _validate_doc(doc: Mapping[str, Any], label: str) -> None:
    if not doc.get("spec_hash"):
        raise CompareError(f"{label} result document is missing spec_hash")
    if not doc.get("scores_reported"):
        raise CompareError(f"{label} run did not report scores (gate failure or incomplete run)")
    rows = doc.get("case_rows")
    if not isinstance(rows, list) or not rows:
        raise CompareError(f"{label} result document contains no case_rows")


def _resolve_arm_pairs(
    base_arms: set[str],
    cand_arms: set[str],
    arm_baseline: str | None,
    arm_candidate: str | None,
) -> list[tuple[str, str]]:
    if arm_baseline is not None or arm_candidate is not None:
        b_arm = arm_baseline or (next(iter(base_arms)) if len(base_arms) == 1 else "")
        c_arm = arm_candidate or (next(iter(cand_arms)) if len(cand_arms) == 1 else "")
        if b_arm not in base_arms:
            raise CompareError(f"baseline arm {b_arm!r} not found in baseline case_rows ({sorted(base_arms)})")
        if c_arm not in cand_arms:
            raise CompareError(f"candidate arm {c_arm!r} not found in candidate case_rows ({sorted(cand_arms)})")
        return [(b_arm, c_arm)]

    if len(base_arms) == 1 and len(cand_arms) == 1:
        return [(next(iter(base_arms)), next(iter(cand_arms)))]

    shared = sorted(base_arms & cand_arms)
    if not shared:
        raise CompareError(
            f"no matching arms between baseline {sorted(base_arms)} and candidate {sorted(cand_arms)}; "
            "specify arm_baseline and arm_candidate explicitly"
        )
    return [(arm, arm) for arm in shared]


def _pair_outcomes(
    base_rows: Sequence[Mapping[str, Any]],
    cand_rows: Sequence[Mapping[str, Any]],
    *,
    seed: int,
    resamples: int,
) -> dict[str, Any]:
    cand_by_id = {str(r["case_id"]): r for r in cand_rows}
    base_by_id = {str(r["case_id"]): r for r in base_rows}
    if set(base_by_id) != set(cand_by_id):
        raise CompareError("baseline and candidate case_id sets do not match for pairing")

    ordered_ids = sorted(base_by_id)
    base_vals = [1 if bool(base_by_id[cid]["correct"]) else 0 for cid in ordered_ids]
    cand_vals = [1 if bool(cand_by_id[cid]["correct"]) else 0 for cid in ordered_ids]

    improved_ids = [cid for cid, b, c in zip(ordered_ids, base_vals, cand_vals) if b == 0 and c == 1]
    regressed_ids = [cid for cid, b, c in zip(ordered_ids, base_vals, cand_vals) if b == 1 and c == 0]
    unsolved_gap_ids = [cid for cid, b, c in zip(ordered_ids, base_vals, cand_vals) if b == 0 and c == 0]
    mastered_held = sum(1 for b, c in zip(base_vals, cand_vals) if b == 1 and c == 1)
    tied_count = len(unsolved_gap_ids) + mastered_held

    ci_low, ci_high = paired_bootstrap_ci(base_vals, cand_vals, seed=seed, resamples=resamples)
    base_score = sum(base_vals) / len(ordered_ids)
    cand_score = sum(cand_vals) / len(ordered_ids)
    net_delta = cand_score - base_score
    hurt_rate = len(regressed_ids) / len(ordered_ids)
    gain_rate = len(improved_ids) / len(ordered_ids)
    regret_queue = [
        {"case_id": cid, "priority": 2, "quadrant": "regressed"} for cid in regressed_ids
    ] + [
        {"case_id": cid, "priority": 1, "quadrant": "unsolved_gap"} for cid in unsolved_gap_ids
    ]

    sub_deltas: dict[str, dict[str, float]] = {}
    base_subs = [base_by_id[cid].get("sub_metrics") or {} for cid in ordered_ids]
    cand_subs = [cand_by_id[cid].get("sub_metrics") or {} for cid in ordered_ids]
    all_sub_keys = sorted(
        {
            k
            for row_sub in (*base_subs, *cand_subs)
            for k, val in row_sub.items()
            if k != "is_none" and not isinstance(val, bool) and isinstance(val, (int, float))
        }
    )
    for key in all_sub_keys:
        paired_b: list[float] = []
        paired_c: list[float] = []
        for bs, cs in zip(base_subs, cand_subs):
            if key in bs and key in cs and not isinstance(bs[key], bool) and not isinstance(cs[key], bool):
                paired_b.append(float(bs[key]))
                paired_c.append(float(cs[key]))
        if paired_b:
            s_lo, s_hi = paired_bootstrap_ci(paired_b, paired_c, seed=seed, resamples=resamples)
            b_mean = statistics.fmean(paired_b)
            c_mean = statistics.fmean(paired_c)
            sub_deltas[key] = {
                "baseline": b_mean,
                "candidate": c_mean,
                "delta": c_mean - b_mean,
                "ci_low": s_lo,
                "ci_high": s_hi,
            }

    return {
        "n": len(ordered_ids),
        "baseline_score": base_score,
        "candidate_score": cand_score,
        "delta": net_delta,
        "net_delta": net_delta,
        "hurt_rate": hurt_rate,
        "gain_rate": gain_rate,
        "ci_low": ci_low,
        "ci_high": ci_high,
        "mcnemar_p": mcnemar_exact_two_sided(len(regressed_ids), len(improved_ids)),
        "improved": len(improved_ids),
        "regressed": len(regressed_ids),
        "tied": tied_count,
        "unsolved_gap": len(unsolved_gap_ids),
        "mastered_held": mastered_held,
        "improved_case_ids": improved_ids,
        "regressed_case_ids": regressed_ids,
        "unsolved_gap_case_ids": unsolved_gap_ids,
        "regret_queue": regret_queue,
        "sub_metrics": sub_deltas,
    }


def _telemetry_summary(rows: Sequence[Mapping[str, Any]], doc_metric: Mapping[str, Any] | None) -> dict[str, float | None]:
    if doc_metric:
        return {
            "latency_p50_ms": doc_metric.get("latency_p50_ms"),
            "latency_p95_ms": doc_metric.get("latency_p95_ms"),
            "prompt_tokens": doc_metric.get("prompt_tokens"),
            "completion_tokens": doc_metric.get("completion_tokens"),
            "avg_tool_rounds": doc_metric.get("avg_tool_rounds"),
            "tool_recovery_rate": doc_metric.get("tool_recovery_rate"),
            "cache_hit_rate": doc_metric.get("cache_hit_rate"),
        }
    lats = [float(r["latency_ms"]) for r in rows if "latency_ms" in r]
    return {
        "latency_p50_ms": percentile(lats, 0.50) if lats else None,
        "latency_p95_ms": percentile(lats, 0.95) if lats else None,
        "prompt_tokens": None,
        "completion_tokens": None,
        "avg_tool_rounds": None,
        "tool_recovery_rate": None,
        "cache_hit_rate": None,
    }


def _telemetry_delta(
    base_rows: Sequence[Mapping[str, Any]],
    cand_rows: Sequence[Mapping[str, Any]],
    base_metric: Mapping[str, Any] | None,
    cand_metric: Mapping[str, Any] | None,
) -> dict[str, dict[str, float | None]]:
    b_sum = _telemetry_summary(base_rows, base_metric)
    c_sum = _telemetry_summary(cand_rows, cand_metric)
    diff: dict[str, dict[str, float | None]] = {}
    for key in (
        "latency_p50_ms",
        "latency_p95_ms",
        "prompt_tokens",
        "completion_tokens",
        "avg_tool_rounds",
        "tool_recovery_rate",
        "cache_hit_rate",
    ):
        bv = b_sum.get(key)
        cv = c_sum.get(key)
        diff[key] = {
            "baseline": bv,
            "candidate": cv,
            "delta": (float(cv) - float(bv)) if (bv is not None and cv is not None) else None,
        }
    return diff


def _evaluate_pair_gate(
    overall: Mapping[str, Any],
    by_group: Mapping[str, Any],
    telemetry: Mapping[str, Any],
    cfg: CompareGateConfig,
) -> dict[str, Any]:
    hurt_rate = float(overall["hurt_rate"])
    gain_rate = float(overall["gain_rate"])
    net_delta = float(overall["net_delta"])
    if cfg.mode == "none":
        return {
            "mode": "none",
            "verdict": "none",
            "passed": True,
            "hurt_rate": hurt_rate,
            "gain_rate": gain_rate,
            "net_delta": net_delta,
            "noise_floor_delta": float(cfg.noise_floor),
            "cost_gate_status": "not_configured",
            "reasons": [],
        }

    rejections: set[str] = set()
    reasons: list[str] = []

    for grp in cfg.control_groups:
        if grp not in by_group:
            rejections.add("reject_control_group")
            reasons.append(f"missing_control_group:{grp}")
        elif float(by_group[grp]["delta"]) < 0.0:
            rejections.add("reject_control_group")
            reasons.append(f"control_group_regressed:{grp} ({float(by_group[grp]['delta']):+.4f})")

    if cfg.mode == "soft_hurt":
        if hurt_rate > 0.0 and net_delta <= hurt_rate:
            rejections.add("reject_soft_hurt")
            reasons.append(f"soft_hurt_violated: net_delta={net_delta:+.4f} <= hurt_rate={hurt_rate:.4f}")
        elif hurt_rate == 0.0 and net_delta <= 0.0:
            rejections.add("reject_noise_band")
            reasons.append(f"non_positive_net_delta: net_delta={net_delta:+.4f}")
        if cfg.noise_floor > 0.0 and net_delta <= cfg.noise_floor:
            rejections.add("reject_noise_band")
            reasons.append(f"within_noise_band: net_delta={net_delta:+.4f} <= noise_floor={cfg.noise_floor:.4f}")
    elif cfg.mode == "strict_non_regression":
        if hurt_rate > 0.0:
            rejections.add("reject_soft_hurt")
            reasons.append(f"strict_non_regression_violated: hurt_rate={hurt_rate:.4f} > 0")
        if cfg.noise_floor > 0.0 and net_delta < cfg.noise_floor:
            rejections.add("reject_noise_band")
            reasons.append(f"below_noise_floor: net_delta={net_delta:+.4f} < noise_floor={cfg.noise_floor:.4f}")

    cost_gate_status = "not_configured"
    has_token_budget = cfg.token_budget_base is not None or cfg.token_budget_slope is not None
    has_latency_budget = (
        cfg.latency_p95_budget_base_ms is not None or cfg.latency_p95_budget_slope_ms is not None
    )
    if has_token_budget or has_latency_budget:
        cost_gate_status = "ok"
    if has_token_budget:
        p_delta = (telemetry.get("prompt_tokens") or {}).get("delta")
        c_delta = (telemetry.get("completion_tokens") or {}).get("delta")
        if p_delta is None or c_delta is None:
            cost_gate_status = "telemetry_unavailable"
            rejections.add("reject_cost_budget")
            reasons.append("token_telemetry_unavailable")
        else:
            delta_tokens = float(p_delta) + float(c_delta)
            allowed_tokens = float(cfg.token_budget_base or 0.0) + float(cfg.token_budget_slope or 0.0) * max(
                net_delta, 0.0
            )
            if delta_tokens > allowed_tokens:
                cost_gate_status = "exceeded"
                rejections.add("reject_cost_budget")
                reasons.append(f"token_budget_exceeded: delta={delta_tokens:+.1f} > allowed={allowed_tokens:.1f}")
    if has_latency_budget:
        lat_delta = (telemetry.get("latency_p95_ms") or {}).get("delta")
        if lat_delta is None:
            if cost_gate_status != "exceeded":
                cost_gate_status = "telemetry_unavailable"
            rejections.add("reject_cost_budget")
            reasons.append("latency_p95_telemetry_unavailable")
        else:
            allowed_ms = float(cfg.latency_p95_budget_base_ms or 0.0) + float(
                cfg.latency_p95_budget_slope_ms or 0.0
            ) * max(net_delta, 0.0)
            if float(lat_delta) > allowed_ms:
                cost_gate_status = "exceeded"
                rejections.add("reject_cost_budget")
                reasons.append(f"latency_p95_exceeded: delta={float(lat_delta):+.1f}ms > allowed={allowed_ms:.1f}ms")

    verdict = next((v for v in _VERDICT_PRECEDENCE if v in rejections), "promote")
    return {
        "mode": cfg.mode,
        "verdict": verdict,
        "passed": verdict == "promote",
        "hurt_rate": hurt_rate,
        "gain_rate": gain_rate,
        "net_delta": net_delta,
        "noise_floor_delta": float(cfg.noise_floor),
        "cost_gate_status": cost_gate_status,
        "reasons": reasons,
    }


def _aggregate_overall_gate(comparisons: Sequence[Mapping[str, Any]], cfg: CompareGateConfig) -> dict[str, Any]:
    gates = [c["gate"] for c in comparisons]
    if cfg.mode == "none":
        return {
            "mode": "none",
            "verdict": "none",
            "passed": True,
            "control_groups": list(cfg.control_groups),
            "pair_count": len(gates),
            "rejected_pairs": 0,
            "reasons": [],
        }
    verdicts = {g["verdict"] for g in gates}
    overall_verdict = next((v for v in _VERDICT_PRECEDENCE if v in verdicts), "promote")
    reasons = [r for g in gates for r in g.get("reasons") or []]
    return {
        "mode": cfg.mode,
        "verdict": overall_verdict,
        "passed": all(bool(g["passed"]) for g in gates),
        "control_groups": list(cfg.control_groups),
        "pair_count": len(gates),
        "rejected_pairs": sum(1 for g in gates if not g["passed"]),
        "reasons": reasons,
    }


def compare_result_documents(
    baseline: Mapping[str, Any],
    candidate: Mapping[str, Any],
    *,
    arm_baseline: str | None = None,
    arm_candidate: str | None = None,
    gate_config: CompareGateConfig | None = None,
) -> dict[str, Any]:
    """Compare two sanitized benchmark result documents sharing the same ``spec_hash``."""
    _validate_doc(baseline, "baseline")
    _validate_doc(candidate, "candidate")

    if baseline["spec_hash"] != candidate["spec_hash"]:
        raise CompareError(
            f"spec_hash mismatch: baseline={baseline['spec_hash']} != candidate={candidate['spec_hash']}"
        )

    cfg = gate_config or CompareGateConfig()
    stats_cfg = candidate.get("stats_config") or baseline.get("stats_config") or {}
    seed = int(stats_cfg.get("seed", 20261012))
    resamples = int(stats_cfg.get("bootstrap_resamples", 2000))

    base_rows = list(baseline["case_rows"])
    cand_rows = list(candidate["case_rows"])
    base_arms = {str(r["arm"]) for r in base_rows}
    cand_arms = {str(r["arm"]) for r in cand_rows}
    arm_pairs = _resolve_arm_pairs(base_arms, cand_arms, arm_baseline, arm_candidate)

    datasets = sorted({str(r["dataset"]) for r in base_rows} & {str(r["dataset"]) for r in cand_rows})
    if not datasets:
        raise CompareError("baseline and candidate share no dataset names")

    comparisons: list[dict[str, Any]] = []
    all_regressed: list[dict[str, str]] = []
    for ds in datasets:
        for b_arm, c_arm in arm_pairs:
            ds_base = [r for r in base_rows if str(r["dataset"]) == ds and str(r["arm"]) == b_arm]
            ds_cand = [r for r in cand_rows if str(r["dataset"]) == ds and str(r["arm"]) == c_arm]
            if not ds_base or not ds_cand:
                continue
            overall = _pair_outcomes(ds_base, ds_cand, seed=seed, resamples=resamples)
            for cid in overall["regressed_case_ids"]:
                all_regressed.append({"dataset": ds, "baseline_arm": b_arm, "candidate_arm": c_arm, "case_id": cid})

            group_names = sorted({str(r.get("group") or "ungrouped") for r in ds_base} | {str(r.get("group") or "ungrouped") for r in ds_cand})
            by_group: dict[str, Any] = {}
            if any(r.get("group") is not None for r in ds_base + ds_cand):
                for grp in group_names:
                    gb = [r for r in ds_base if (r.get("group") or "ungrouped") == grp]
                    gc = [r for r in ds_cand if (r.get("group") or "ungrouped") == grp]
                    if gb and gc:
                        by_group[grp] = _pair_outcomes(gb, gc, seed=seed, resamples=resamples)

            base_metrics = ((baseline.get("report") or {}).get("metrics") or {}).get(ds, {}).get(b_arm)
            cand_metrics = ((candidate.get("report") or {}).get("metrics") or {}).get(ds, {}).get(c_arm)
            telemetry = _telemetry_delta(ds_base, ds_cand, base_metrics, cand_metrics)
            comparisons.append(
                {
                    "dataset": ds,
                    "baseline_arm": b_arm,
                    "candidate_arm": c_arm,
                    "overall": overall,
                    "by_group": by_group,
                    "telemetry": telemetry,
                    "gate": _evaluate_pair_gate(overall, by_group, telemetry, cfg),
                }
            )

    if not comparisons:
        raise CompareError("no matching (dataset, arm) pairs found between baseline and candidate")

    return {
        "spec_hash": baseline["spec_hash"],
        "seed": seed,
        "bootstrap_resamples": resamples,
        "comparisons": comparisons,
        "regressed_cases": all_regressed,
        "overall_gate": _aggregate_overall_gate(comparisons, cfg),
    }


def compare_result_files(
    baseline_path: Path,
    candidate_path: Path,
    *,
    arm_baseline: str | None = None,
    arm_candidate: str | None = None,
    gate_config: CompareGateConfig | None = None,
) -> dict[str, Any]:
    """Load two result JSON files and return their paired comparison payload."""
    base_doc = json.loads(baseline_path.read_text(encoding="utf-8"))
    cand_doc = json.loads(candidate_path.read_text(encoding="utf-8"))
    return compare_result_documents(
        base_doc,
        cand_doc,
        arm_baseline=arm_baseline,
        arm_candidate=arm_candidate,
        gate_config=gate_config,
    )


def _sync_bench_control_invariants(
    store: Any,
    comps: Sequence[Mapping[str, Any]],
    control_groups: Sequence[str],
    spec_hash: str,
    commit_sha: str,
) -> None:
    if not control_groups:
        return
    aggregated: dict[str, tuple[str, str, bool]] = {}
    for comp in comps:
        ds = str(comp.get("dataset") or "")
        by_group = comp.get("by_group") or {}
        for grp in control_groups:
            inv_id = f"bench:{ds}:{grp}"
            pair_ok = grp in by_group and float(by_group[grp].get("delta", -1.0)) >= 0.0
            prev = aggregated.get(inv_id)
            aggregated[inv_id] = (ds, grp, pair_ok if prev is None else (prev[2] and pair_ok))

    existing_invs = {str(r["invariant_id"]): r for r in store.list_invariants(limit=200)}
    for inv_id, (ds, grp, passed) in aggregated.items():
        if inv_id in existing_invs and existing_invs[inv_id]["status"] == "retired":
            continue
        if inv_id not in existing_invs:
            if passed:
                store.record_verified_invariant(
                    invariant_id=inv_id,
                    oracle_type="bench_group_floor",
                    oracle_ref=f"{ds}:{grp}",
                    spec_hash=spec_hash[:16],
                    last_verified_sha=commit_sha,
                    confirmed_by="auto",
                )
        else:
            store.evaluate_invariant(
                invariant_id=inv_id,
                passed=passed,
                current_sha=commit_sha,
                current_spec_hash=spec_hash[:16],
            )


def record_bench_compare_to_target(
    target: str,
    diff: Mapping[str, Any],
    *,
    model_id: str = "unknown",
    commit_sha: str = "HEAD",
) -> Path:
    """Persist latest_bench_compare.json, SIM causal memory entry, and control-group invariants under TESTAGENT_HOME."""
    from testagent.paths import get_target_dir
    from testagent.store import CausalOutcomeClass, FindingsStore

    tdir = get_target_dir(target)
    tdir.mkdir(parents=True, exist_ok=True)
    latest_path = tdir / "latest_bench_compare.json"
    latest_path.write_text(json.dumps(diff, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    spec_hash = str(diff.get("spec_hash") or "")
    gate = diff.get("overall_gate") or {}
    verdict = str(gate.get("verdict") or "none")
    comps = diff.get("comparisons") or []
    deltas = [float((c.get("overall") or {}).get("delta", 0.0)) for c in comps]
    hurt_rates = [float((c.get("overall") or {}).get("hurt_rate", 0.0)) for c in comps]
    gain_rates = [float((c.get("overall") or {}).get("gain_rate", 0.0)) for c in comps]
    mean_delta = sum(deltas) / len(deltas) if deltas else 0.0
    max_hurt = max(hurt_rates) if hurt_rates else 0.0
    mean_gain = sum(gain_rates) / len(gain_rates) if gain_rates else 0.0

    outcome_class: CausalOutcomeClass
    if verdict in ("reject_control_group", "reject_soft_hurt"):
        outcome_class = "regressed"
    elif verdict in ("reject_noise_band", "reject_cost_budget"):
        outcome_class = "neutral_noise"
    elif verdict == "promote":
        outcome_class = "helped"
    elif mean_delta < 0.0:
        outcome_class = "regressed"
    elif mean_delta > max_hurt:
        outcome_class = "helped"
    else:
        outcome_class = "neutral_noise"

    sig_payload = json.dumps(
        [(c.get("dataset"), c.get("baseline_arm"), c.get("candidate_arm")) for c in comps],
        separators=(",", ":"),
    )
    sig_hash = hashlib.sha256(f"{spec_hash}:{sig_payload}".encode()).hexdigest()[:16]

    control_groups = [str(g) for g in (gate.get("control_groups") or []) if g]
    with FindingsStore(target) as store:
        store.record_causal_memory(
            root_cause_taxonomy="bench_compare",
            action_kind="bench_arm_eval",
            action_signature_hash=sig_hash,
            scope_predicates={"control_groups": control_groups},
            predicted_effect="promote",
            observed_effect=verdict,
            observed_delta={"net_delta": mean_delta, "max_hurt_rate": max_hurt, "gain_rate": mean_gain},
            outcome_class=outcome_class,
            model_tier=0,
            model_id=model_id,
            bench_spec_hash=spec_hash,
            commit_sha=commit_sha,
            provenance={"gate_mode": gate.get("mode", "none")},
        )
        _sync_bench_control_invariants(store, comps, control_groups, spec_hash, commit_sha)
    return latest_path


def _pct_signed(value: float) -> str:
    sign = "+" if value > 0 else ""
    return f"{sign}{value * 100:.1f}%"


def render_compare_markdown(diff: Mapping[str, Any]) -> str:
    """Render a paired A/B comparison document as concise Markdown."""
    lines = [
        "# Benchmark A/B Comparison",
        "",
        f"- Spec hash: `{diff['spec_hash']}`",
        "",
        "## Score Deltas",
        "",
        "| Dataset | Pair | Base -> Cand | Signed Delta | 95% CI | McNemar p | Improved / Regressed / Tied |",
        "|---|---|---|---|---|---|---|",
    ]
    for entry in diff["comparisons"]:
        ov = entry["overall"]
        lines.append(
            f"| {entry['dataset']} | `{entry['baseline_arm']}` -> `{entry['candidate_arm']}` "
            f"| {ov['baseline_score'] * 100:.1f}% -> {ov['candidate_score'] * 100:.1f}% "
            f"| {_pct_signed(ov['delta'])} "
            f"| [{_pct_signed(ov['ci_low'])}, {_pct_signed(ov['ci_high'])}] "
            f"| {ov['mcnemar_p']:.4f} "
            f"| +{ov['improved']} / -{ov['regressed']} / ={ov['tied']} |"
        )
    lines.append("")

    group_rows: list[str] = []
    for entry in diff["comparisons"]:
        for grp, gdata in sorted((entry.get("by_group") or {}).items()):
            reg = ", ".join(gdata["regressed_case_ids"]) or "none"
            group_rows.append(
                f"| {entry['dataset']} | `{entry['baseline_arm']}` -> `{entry['candidate_arm']}` | {grp} "
                f"| {gdata['baseline_score'] * 100:.1f}% -> {gdata['candidate_score'] * 100:.1f}% "
                f"| {_pct_signed(gdata['delta'])} "
                f"| [{_pct_signed(gdata['ci_low'])}, {_pct_signed(gdata['ci_high'])}] "
                f"| +{gdata['improved']} / -{gdata['regressed']} / ={gdata['tied']} | {reg} |"
            )
    if group_rows:
        lines.extend(
            [
                "## Group Deltas",
                "",
                "| Dataset | Pair | Group | Base -> Cand | Signed Delta | 95% CI | + / - / = | Regressed IDs |",
                "|---|---|---|---|---|---|---|---|",
                *group_rows,
                "",
            ]
        )

    telem_rows: list[str] = []
    for entry in diff["comparisons"]:
        t = entry.get("telemetry") or {}
        parts = []
        for k in ("latency_p50_ms", "latency_p95_ms", "prompt_tokens", "completion_tokens", "avg_tool_rounds"):
            row = t.get(k) or {}
            if row.get("delta") is not None:
                sign = "+" if row["delta"] > 0 else ""
                parts.append(f"{k}: {row['baseline']:.2f}->{row['candidate']:.2f} ({sign}{row['delta']:.2f})")
        for k in ("tool_recovery_rate", "cache_hit_rate"):
            row = t.get(k) or {}
            if row.get("delta") is not None:
                parts.append(f"{k}: {row['baseline'] * 100:.1f}%->{row['candidate'] * 100:.1f}% ({_pct_signed(row['delta'])})")
        if parts:
            telem_rows.append(f"- **{entry['dataset']} (`{entry['baseline_arm']}` -> `{entry['candidate_arm']}`)**: " + "; ".join(parts))
    if telem_rows:
        lines.extend(["## Telemetry Deltas", "", *telem_rows, ""])

    lines.extend(["## Regressed Case IDs", ""])
    if diff.get("regressed_cases"):
        for item in diff["regressed_cases"]:
            lines.append(
                f"- `{item['dataset']}` (`{item['baseline_arm']}` -> `{item['candidate_arm']}`): `{item['case_id']}`"
            )
    else:
        lines.append("None.")
    overall_gate = diff.get("overall_gate") or {}
    if overall_gate.get("mode", "none") != "none":
        lines.extend(
            [
                "",
                "## Promotion Gate",
                "",
                f"- Mode: `{overall_gate['mode']}` | Verdict: `{overall_gate['verdict']}` | Passed: `{overall_gate['passed']}`",
            ]
        )
        for rsn in overall_gate.get("reasons") or []:
            lines.append(f"- Reason: `{rsn}`")
    lines.append("")
    return "\n".join(lines) + "\n"
