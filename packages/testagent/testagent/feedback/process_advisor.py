"""Structurally firewalled read-only cross-run Process Advisor & Standing Rules (v1.3 P3, FR6).

Note: Standalone Lab-Only mode runs Process Advisor locally; in Full-Suite mode,
long-term organizational harness evolution is consolidated in the control plane
via zero-content `proof-receipt.v1.telemetry` rollup.
"""

from __future__ import annotations

import hashlib
import json
import tomllib
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from testagent.contracts import Finding
from testagent.paths import get_target_dir
from testagent.privacy.classify import match_glob, normalize_relpath
from testagent.store import FindingsStore
from testagent.targets.triage import load_triage_profile

StandingRuleStatus = Literal["proposed", "approved", "review_for_retirement", "retired"]
RuleCategory = Literal["escalation", "arch_threshold", "flaky_quarantine", "dead_end_guard"]

_SEVERITY_RANK: dict[str, int] = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_RANK_TO_SEVERITY: dict[int, str] = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "info"}
_DISMISSED_LIFECYCLES = frozenset({"wont_fix", "false_positive"})


class RuleScopePredicates(BaseModel):
    """Scoped `[iff]` applicability predicates attached to a StandingVerificationRule."""

    model_config = ConfigDict(extra="forbid")

    rigor_in: list[str] = Field(default_factory=list)
    required_traits: list[str] = Field(default_factory=list)
    path_globs: list[str] = Field(default_factory=list)
    min_severity: Literal["critical", "high", "medium", "low", "info"] | None = None


class ReplayRuleReport(BaseModel):
    """Zero-cost offline historical replay scorecard for a StandingVerificationRule."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str
    target: str
    total_runs: int
    context_fallback_runs: int
    fired_runs: int
    historical_true_hits: int
    historical_false_alarms: int
    precision_proxy: float
    estimated_escalation_overhead_rate: float
    passed: bool
    reasons: list[str] = Field(default_factory=list)


class ProcessAdvisorInput(BaseModel):
    """Strict data-firewall DTO: accepts ONLY cross-run aggregate counters (no source/diffs/prompts)."""

    model_config = ConfigDict(extra="forbid")

    target: str
    completed_runs: int = 0
    finding_taxonomy_counts: dict[str, int] = Field(default_factory=dict)
    dismissed_counts: dict[str, int] = Field(default_factory=dict)
    dead_end_taxonomy_counts: dict[str, int] = Field(default_factory=dict)
    broken_invariant_counts: dict[str, int] = Field(default_factory=dict)
    adversarial_verdict_counts: dict[str, int] = Field(default_factory=dict)


class StandingVerificationRule(BaseModel):
    """Proposed or human-approved process verification rule stored under TESTAGENT_HOME."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str
    target: str
    category: RuleCategory
    trigger_taxonomy: str
    action: str
    evidence_count: int
    status: StandingRuleStatus = "proposed"
    hits_since_approval: int = 0
    runs_since_last_hit: int = 0
    scope_predicates: RuleScopePredicates = Field(default_factory=RuleScopePredicates)
    narrowing_revisions: int = 0
    approved_via_override: bool = False
    override_reason: str = ""
    created_at: str
    updated_at: str


class ProcessAdvisorReport(BaseModel):
    """Structured outcome of cross-run read-only process analysis."""

    model_config = ConfigDict(extra="forbid")

    target: str
    status: Literal["ok", "insufficient_history"]
    completed_runs: int
    min_runs_required: int
    proposed_rules: list[StandingVerificationRule] = Field(default_factory=list)
    retirement_candidates: list[str] = Field(default_factory=list)


def get_standing_rules_path(target: str) -> Path:
    """Return `TESTAGENT_HOME/<target>/standing_rules.toml` path."""
    return get_target_dir(target) / "standing_rules.toml"


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _make_rule_id(category: RuleCategory, trigger_taxonomy: str) -> str:
    digest = hashlib.sha256(f"{category}:{trigger_taxonomy}".encode()).hexdigest()[:10]
    return f"rule_{digest}"


def collect_process_aggregates(store: FindingsStore) -> ProcessAdvisorInput:
    """Extract strictly zero-content cross-run aggregate counters from `FindingsStore`."""
    runs = store.list_runs(limit=500)
    completed = sum(1 for r in runs if r.get("status") == "completed")

    finding_counts: dict[str, int] = {}
    dismissed_counts: dict[str, int] = {}
    for row in store.list_findings(limit=1000):
        tax = str(row.get("category") or "unknown")
        if row.get("lifecycle") == "wont_fix":
            dismissed_counts[tax] = dismissed_counts.get(tax, 0) + 1
        else:
            finding_counts[tax] = finding_counts.get(tax, 0) + 1

    dead_end_counts: dict[str, int] = {}
    for de in store.list_dead_ends(limit=1000):
        tax = str(de.get("failure_taxonomy") or "unknown")
        dead_end_counts[tax] = dead_end_counts.get(tax, 0) + 1

    inv_counts: dict[str, int] = {}
    for inv in store.list_invariants(limit=500):
        if inv.get("status") == "invariant_broken_needs_decision":
            otype = str(inv.get("oracle_type") or "unknown")
            inv_counts[otype] = inv_counts.get(otype, 0) + 1

    adv_counts: dict[str, int] = {}
    for cmp_row in store.list_adversarial_comparisons(limit=500):
        v = str(cmp_row.get("verdict_code") or "unknown")
        adv_counts[v] = adv_counts.get(v, 0) + 1

    return ProcessAdvisorInput(
        target=store.target,
        completed_runs=completed,
        finding_taxonomy_counts=finding_counts,
        dismissed_counts=dismissed_counts,
        dead_end_taxonomy_counts=dead_end_counts,
        broken_invariant_counts=inv_counts,
        adversarial_verdict_counts=adv_counts,
    )


def analyze_process_history(
    agg: ProcessAdvisorInput,
    *,
    existing_rules: list[StandingVerificationRule] | tuple[StandingVerificationRule, ...] = (),
    min_runs: int = 5,
    min_recurrence: int = 3,
    retirement_idle_runs: int = 20,
) -> ProcessAdvisorReport:
    """Mine recurring process bottlenecks from zero-content counters without modifying target code."""
    if agg.completed_runs < min_runs:
        return ProcessAdvisorReport(
            target=agg.target,
            status="insufficient_history",
            completed_runs=agg.completed_runs,
            min_runs_required=min_runs,
        )

    existing_by_id = {r.rule_id: r for r in existing_rules}
    now = _utc_now()
    proposed: list[StandingVerificationRule] = []

    def _maybe_propose(category: RuleCategory, taxonomy: str, count: int, action: str) -> None:
        if count < min_recurrence:
            return
        rid = _make_rule_id(category, taxonomy)
        if rid in existing_by_id:
            return
        proposed.append(
            StandingVerificationRule(
                rule_id=rid,
                target=agg.target,
                category=category,
                trigger_taxonomy=taxonomy,
                action=action,
                evidence_count=count,
                status="proposed",
                created_at=now,
                updated_at=now,
            )
        )

    for tax, cnt in sorted(agg.dead_end_taxonomy_counts.items()):
        _maybe_propose("dead_end_guard", tax, cnt, f"escalate_side_by_side_earlier_on:{tax}")
    for tax, cnt in sorted(agg.finding_taxonomy_counts.items()):
        cat: RuleCategory = "arch_threshold" if tax == "architecture" else "escalation"
        _maybe_propose(cat, tax, cnt, f"prioritize_probe_for:{tax}")
    for tax, cnt in sorted(agg.dismissed_counts.items()):
        _maybe_propose("flaky_quarantine", tax, cnt, f"review_signal_noise_threshold:{tax}")

    retirement_candidates: list[str] = []
    for rule in existing_rules:
        if rule.status == "approved" and rule.runs_since_last_hit >= retirement_idle_runs:
            rule.status = "review_for_retirement"
            rule.updated_at = now
            retirement_candidates.append(rule.rule_id)

    return ProcessAdvisorReport(
        target=agg.target,
        status="ok",
        completed_runs=agg.completed_runs,
        min_runs_required=min_runs,
        proposed_rules=proposed,
        retirement_candidates=retirement_candidates,
    )


def load_standing_rules(target: str) -> list[StandingVerificationRule]:
    """Load persisted `StandingVerificationRule` list from `TESTAGENT_HOME/<target>/standing_rules.toml`."""
    path = get_standing_rules_path(target)
    if not path.is_file():
        return []
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    raw_rules = data.get("rules") or []
    return [StandingVerificationRule.model_validate(item) for item in raw_rules]


def save_standing_rules(target: str, rules: list[StandingVerificationRule] | tuple[StandingVerificationRule, ...]) -> Path:
    """Persist `StandingVerificationRule` entries strictly under `TESTAGENT_HOME` (UTF-8 without BOM)."""
    path = get_standing_rules_path(target)
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [f"# TestAgent Standing Verification Rules ({target})", ""]
    for r in rules:
        sp = r.scope_predicates
        lines.extend(
            [
                "[[rules]]",
                f"rule_id = {json.dumps(r.rule_id)}",
                f"target = {json.dumps(r.target)}",
                f"category = {json.dumps(r.category)}",
                f"trigger_taxonomy = {json.dumps(r.trigger_taxonomy)}",
                f"action = {json.dumps(r.action)}",
                f"evidence_count = {r.evidence_count}",
                f"status = {json.dumps(r.status)}",
                f"hits_since_approval = {r.hits_since_approval}",
                f"runs_since_last_hit = {r.runs_since_last_hit}",
                f"narrowing_revisions = {r.narrowing_revisions}",
                f"approved_via_override = {'true' if r.approved_via_override else 'false'}",
                f"override_reason = {json.dumps(r.override_reason)}",
                f"created_at = {json.dumps(r.created_at)}",
                f"updated_at = {json.dumps(r.updated_at)}",
                "[rules.scope_predicates]",
                f"rigor_in = {json.dumps(list(sp.rigor_in))}",
                f"required_traits = {json.dumps(list(sp.required_traits))}",
                f"path_globs = {json.dumps(list(sp.path_globs))}",
            ]
        )
        if sp.min_severity is not None:
            lines.append(f"min_severity = {json.dumps(sp.min_severity)}")
        lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def rule_matches_run_context(
    rule: StandingVerificationRule,
    *,
    rigor: str | None,
    traits: Sequence[str] = (),
) -> bool:
    """Evaluate `[iff]` run-level predicates (`rigor_in`, `required_traits`) deterministically."""
    sp = rule.scope_predicates
    if sp.rigor_in and (not rigor or rigor.strip().lower() not in {r.strip().lower() for r in sp.rigor_in}):
        return False
    if sp.required_traits:
        norm_traits = {str(t).strip().lstrip("+").lower() for t in traits if str(t).strip()}
        req_traits = {str(t).strip().lstrip("+").lower() for t in sp.required_traits if str(t).strip()}
        if not req_traits.issubset(norm_traits):
            return False
    return True


def rule_matches_finding_fields(
    rule: StandingVerificationRule,
    *,
    category: str,
    severity: str,
    path: str | None,
    probe: str = "",
    rule_id: str = "",
) -> bool:
    """Evaluate `[iff]` finding-level predicates (`min_severity`, `path_globs`) without reading code."""
    if rule.trigger_taxonomy not in {category, probe, rule_id}:
        return False
    sp = rule.scope_predicates
    if sp.min_severity:
        min_rank = _SEVERITY_RANK.get(sp.min_severity.strip().lower(), 0)
        sev_rank = _SEVERITY_RANK.get(severity.strip().lower(), 0)
        if sev_rank < min_rank:
            return False
    if sp.path_globs:
        if not path:
            return False
        if not any(match_glob(path, pat) for pat in sp.path_globs):
            return False
    return True


def _classify_event_signal(rule: StandingVerificationRule, event: Mapping[str, Any]) -> Literal["true_hit", "false_alarm", "neutral"]:
    lifecycle = str(event.get("lifecycle") or "")
    status = str(event.get("status") or "")
    is_dismissed = lifecycle in _DISMISSED_LIFECYCLES
    is_proven_or_fixed = lifecycle == "verified_fixed" or status == "proven"
    if rule.category == "flaky_quarantine":
        if is_dismissed:
            return "true_hit"
        if is_proven_or_fixed:
            return "false_alarm"
        return "neutral"
    if is_dismissed:
        return "false_alarm"
    if is_proven_or_fixed:
        return "true_hit"
    return "neutral"


def _score_world_for_rule(rule: StandingVerificationRule, world: Mapping[str, Any]) -> tuple[int, int]:
    if rule.category == "dead_end_guard":
        hits = sum(1 for tax in (world.get("dead_end_taxonomies") or ()) if str(tax) == rule.trigger_taxonomy)
        return hits, 0

    run_true = 0
    run_false = 0
    for ev in world.get("events") or ():
        if not rule_matches_finding_fields(
            rule,
            category=str(ev.get("category") or ""),
            severity=str(ev.get("severity") or ""),
            path=ev.get("path"),
        ):
            continue
        sig = _classify_event_signal(rule, ev)
        if sig == "true_hit":
            run_true += 1
        elif sig == "false_alarm":
            run_false += 1

    if rule.category in ("escalation", "arch_threshold"):
        broken_types = {str(t) for t in (world.get("broken_invariant_types") or ())}
        if rule.trigger_taxonomy in broken_types:
            run_true += 1
    return run_true, run_false


def replay_standing_rule(
    store: FindingsStore,
    rule: StandingVerificationRule,
    *,
    fallback_rigor: str | None = None,
    fallback_traits: Sequence[str] = (),
    min_true_hits: int = 3,
    min_precision: float = 0.60,
    max_overhead: float = 0.80,
    limit_runs: int = 200,
) -> ReplayRuleReport:
    """Simulate a StandingVerificationRule over zero-content historical replay worlds (0 LLM, 0 sandbox)."""
    worlds = store.list_run_replay_events(limit_runs=limit_runs)
    total_runs = len(worlds)
    context_fallback_runs = 0
    fired_runs = 0
    true_hits = 0
    false_alarms = 0

    for world in worlds:
        r_ctx = world.get("run_context")
        if r_ctx is None:
            context_fallback_runs += 1
            eff_rigor = fallback_rigor
            eff_traits = list(fallback_traits)
        else:
            eff_rigor = r_ctx.get("rigor")
            eff_traits = list(r_ctx.get("traits") or [])

        if not rule_matches_run_context(rule, rigor=eff_rigor, traits=eff_traits):
            continue

        run_true, run_false = _score_world_for_rule(rule, world)
        if run_true > 0 or run_false > 0:
            fired_runs += 1
            true_hits += run_true
            false_alarms += run_false

    denom = true_hits + false_alarms
    precision = round(true_hits / denom, 4) if denom > 0 else 0.0
    overhead = round(fired_runs / total_runs, 4) if total_runs > 0 else 0.0

    reasons: list[str] = []
    if total_runs == 0:
        reasons.append("no_completed_runs")
    if true_hits < min_true_hits:
        reasons.append(f"insufficient_true_hits:{true_hits}<{min_true_hits}")
    if precision < min_precision:
        reasons.append(f"low_precision:{precision:.2f}<{min_precision:.2f}")
    if overhead > max_overhead:
        reasons.append(f"high_overhead:{overhead:.2f}>{max_overhead:.2f}")

    return ReplayRuleReport(
        rule_id=rule.rule_id,
        target=rule.target,
        total_runs=total_runs,
        context_fallback_runs=context_fallback_runs,
        fired_runs=fired_runs,
        historical_true_hits=true_hits,
        historical_false_alarms=false_alarms,
        precision_proxy=precision,
        estimated_escalation_overhead_rate=overhead,
        passed=len(reasons) == 0,
        reasons=reasons,
    )


def _derive_dir_glob(relpath: str) -> str:
    norm = normalize_relpath(relpath)
    parts = [p for p in norm.split("/") if p]
    if len(parts) > 1:
        return f"{parts[0]}/**"
    return norm


def _try_narrow_rigor(
    sp: RuleScopePredicates,
    true_events: Sequence[tuple[Mapping[str, Any], str | None]],
    false_events: Sequence[tuple[Mapping[str, Any], str | None]],
) -> bool:
    true_rigors_all = [rig for _, rig in true_events if rig]
    if len(true_rigors_all) != len(true_events):
        return False
    true_rigors = set(true_rigors_all)
    false_rigors = {rig for _, rig in false_events if rig}
    if not true_rigors.isdisjoint(false_rigors):
        return False
    cand_rigors = sorted(true_rigors)
    if sp.rigor_in == cand_rigors:
        return False
    sp.rigor_in = cand_rigors
    return True


def propose_scope_narrowing(
    rule: StandingVerificationRule,
    worlds: Sequence[Mapping[str, Any]],
    *,
    fallback_rigor: str | None = None,
    fallback_traits: Sequence[str] = (),
) -> StandingVerificationRule | None:
    """Narrow an over-broad rule at most once (`narrowing_revisions < 1`); return `None` if exhausted."""
    if rule.narrowing_revisions >= 1:
        return None

    true_events: list[tuple[Mapping[str, Any], str | None]] = []
    false_events: list[tuple[Mapping[str, Any], str | None]] = []
    for world in worlds:
        r_ctx = world.get("run_context")
        eff_rigor = fallback_rigor if r_ctx is None else (str(r_ctx.get("rigor") or "") or None)
        eff_traits = list(fallback_traits) if r_ctx is None else list(r_ctx.get("traits") or [])
        if not rule_matches_run_context(rule, rigor=eff_rigor, traits=eff_traits):
            continue
        for ev in world.get("events") or ():
            if not rule_matches_finding_fields(
                rule,
                category=str(ev.get("category") or ""),
                severity=str(ev.get("severity") or ""),
                path=ev.get("path"),
            ):
                continue
            sig = _classify_event_signal(rule, ev)
            if sig == "true_hit":
                true_events.append((ev, eff_rigor))
            elif sig == "false_alarm":
                false_events.append((ev, eff_rigor))

    if not true_events or not false_events:
        return None

    sp = rule.scope_predicates.model_copy(deep=True)
    changed = False

    true_paths = [str(ev["path"]) for ev, _ in true_events if ev.get("path")]
    false_paths = [str(ev["path"]) for ev, _ in false_events if ev.get("path")]
    if len(true_paths) == len(true_events):
        cand_globs = sorted({_derive_dir_glob(p) for p in true_paths})
        if (
            cand_globs
            and all(not any(match_glob(fp, g) for g in cand_globs) for fp in false_paths)
            and cand_globs != sp.path_globs
        ):
            sp.path_globs = cand_globs
            changed = True

    if not changed:
        min_true_rank = min(_SEVERITY_RANK.get(str(ev.get("severity") or "").lower(), 0) for ev, _ in true_events)
        max_false_rank = max(_SEVERITY_RANK.get(str(ev.get("severity") or "").lower(), 0) for ev, _ in false_events)
        if min_true_rank > max_false_rank and min_true_rank in _RANK_TO_SEVERITY:
            cand_sev = _RANK_TO_SEVERITY[min_true_rank]
            if sp.min_severity != cand_sev:
                sp.min_severity = cand_sev
                changed = True

    if not changed:
        changed = _try_narrow_rigor(sp, true_events, false_events)

    if not changed:
        return None

    return rule.model_copy(
        update={
            "scope_predicates": sp,
            "narrowing_revisions": rule.narrowing_revisions + 1,
            "status": "proposed",
            "updated_at": _utc_now(),
        }
    )


def _set_standing_rule_status(target: str, rule_id: str, new_status: StandingRuleStatus) -> StandingVerificationRule:
    rules = load_standing_rules(target)
    for r in rules:
        if r.rule_id == rule_id:
            r.status = new_status
            r.updated_at = _utc_now()
            save_standing_rules(target, rules)
            return r
    raise KeyError(f"Unknown standing rule '{rule_id}' for target '{target}'")


def approve_standing_rule(
    target: str,
    rule_id: str,
    *,
    store: FindingsStore | None = None,
    force_override: bool = False,
    override_reason: str = "",
    min_true_hits: int = 3,
    min_precision: float = 0.60,
    max_overhead: float = 0.80,
) -> StandingVerificationRule:
    """Replay-gate and explicitly approve a proposed Standing Verification Rule."""
    rules = load_standing_rules(target)
    idx = next((i for i, r in enumerate(rules) if r.rule_id == rule_id), None)
    if idx is None:
        raise KeyError(f"Unknown standing rule '{rule_id}' for target '{target}'")
    rule = rules[idx]
    if rule.status == "retired":
        raise ValueError(f"Cannot approve retired standing rule '{rule_id}' for target '{target}'")

    triage_prof = load_triage_profile(target)
    fb_rigor = triage_prof.rigor if triage_prof is not None else None
    fb_traits = list(triage_prof.traits) if triage_prof is not None else []

    if store is not None:
        replay = replay_standing_rule(
            store,
            rule,
            fallback_rigor=fb_rigor,
            fallback_traits=fb_traits,
            min_true_hits=min_true_hits,
            min_precision=min_precision,
            max_overhead=max_overhead,
        )
    else:
        with FindingsStore(target) as managed_store:
            replay = replay_standing_rule(
                managed_store,
                rule,
                fallback_rigor=fb_rigor,
                fallback_traits=fb_traits,
                min_true_hits=min_true_hits,
                min_precision=min_precision,
                max_overhead=max_overhead,
            )

    if not replay.passed and not force_override:
        raise ValueError(
            f"Replay gate rejected standing rule '{rule_id}': {', '.join(replay.reasons)} "
            "(pass --force-override to bypass)"
        )

    rule.status = "approved"
    if replay.passed:
        rule.approved_via_override = False
        rule.override_reason = ""
    elif force_override:
        rule.approved_via_override = True
        rule.override_reason = override_reason.strip() or "operator_force_override"
    rule.updated_at = _utc_now()
    rules[idx] = rule
    save_standing_rules(target, rules)
    return rule


def replay_standing_rules_for_target(
    target: str,
    *,
    rule_id: str | None = None,
    min_true_hits: int = 3,
    min_precision: float = 0.60,
    max_overhead: float = 0.80,
) -> list[ReplayRuleReport]:
    """Replay all or a specific persisted rule for `target` using fallback triage context."""
    rules = load_standing_rules(target)
    if rule_id:
        rules = [r for r in rules if r.rule_id == rule_id]
        if not rules:
            raise KeyError(f"Unknown standing rule '{rule_id}' for target '{target}'")
    triage_prof = load_triage_profile(target)
    fb_rigor = triage_prof.rigor if triage_prof is not None else None
    fb_traits = list(triage_prof.traits) if triage_prof is not None else []
    with FindingsStore(target) as store:
        return [
            replay_standing_rule(
                store,
                r,
                fallback_rigor=fb_rigor,
                fallback_traits=fb_traits,
                min_true_hits=min_true_hits,
                min_precision=min_precision,
                max_overhead=max_overhead,
            )
            for r in rules
        ]


def retire_standing_rule(target: str, rule_id: str) -> StandingVerificationRule:
    """Explicitly retire an obsolete Standing Verification Rule."""
    return _set_standing_rule_status(target, rule_id, "retired")


def _matches_any_finding(rule: StandingVerificationRule, findings: Sequence[Finding]) -> bool:
    return any(
        rule_matches_finding_fields(
            rule,
            category=f.category,
            severity=f.severity,
            path=f.path,
            probe=f.probe,
            rule_id=f.rule_id or "",
        )
        for f in findings
    )


def record_standing_rule_run_outcomes(
    target: str,
    *,
    findings: Sequence[Finding],
    dead_end_taxonomies: Sequence[str] = (),
    rigor: str | None = None,
    traits: Sequence[str] = (),
) -> list[str]:
    """Update hit/idle counters on `approved` standing rules after a run without mutating target code."""
    rules = load_standing_rules(target)
    approved = [r for r in rules if r.status == "approved"]
    if not approved:
        return []
    de_set = {str(t) for t in dead_end_taxonomies if t}
    now = _utc_now()
    matched_ids: list[str] = []
    for r in approved:
        if not rule_matches_run_context(r, rigor=rigor, traits=traits):
            continue
        hit = r.trigger_taxonomy in de_set if r.category == "dead_end_guard" else _matches_any_finding(r, findings)
        if hit:
            r.hits_since_approval += 1
            r.runs_since_last_hit = 0
            matched_ids.append(r.rule_id)
        else:
            r.runs_since_last_hit += 1
        r.updated_at = now
    save_standing_rules(target, rules)
    return matched_ids
