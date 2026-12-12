"""Scalable per-tier resource budget tracker and calibration support."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
import math
import time
from typing import TYPE_CHECKING, Any

from testagent.contracts import BudgetConfig, BudgetExceeded, Tier, TierBudgetConfig

if TYPE_CHECKING:
    from testagent.store import FindingsStore


@dataclass
class TierUsage:
    """Mutable usage counters for a single tier."""

    calls: int = 0
    tokens: int = 0
    sessions: int = 0


@dataclass
class BudgetTracker:
    """Enforces scalable per-tier call, token, session, and wall-time limits."""

    config: BudgetConfig
    calibrate: bool = False
    _started_monotonic: float = field(default_factory=time.monotonic)
    _usage: dict[Tier, TierUsage] = field(default_factory=lambda: {t: TierUsage() for t in Tier})

    def _tier_cfg(self, tier: Tier) -> TierBudgetConfig | None:
        return getattr(self.config, tier.name, None)

    def _effective_limit(self, base_val: int | float | None, tier: Tier) -> float | None:
        if base_val is None:
            return None
        if self.calibrate and tier in (Tier.T0_LOCAL, Tier.T1_TRUSTED_HOST):
            return None
        mult = self.config.scale * (3.0 if self.calibrate else 1.0)
        return base_val * mult

    def elapsed_s(self) -> float:
        return time.monotonic() - self._started_monotonic

    def check_wall(self, tier: Tier) -> None:
        elapsed = self.elapsed_s()
        max_wall = self._effective_limit(self.config.max_wall_s, tier)
        if max_wall is not None and elapsed > max_wall:
            raise BudgetExceeded(f"Run wall-time budget exceeded ({elapsed:.1f}s > {max_wall:.1f}s)")
        tcfg = self._tier_cfg(tier)
        if tcfg and tcfg.wall_s is not None:
            tier_wall = self._effective_limit(tcfg.wall_s, tier)
            if tier_wall is not None and elapsed > tier_wall:
                raise BudgetExceeded(f"Tier {tier.name} wall_s budget exceeded ({elapsed:.1f}s > {tier_wall:.1f}s)")

    def reserve(self, tier: Tier, *, is_session: bool = False) -> None:
        """Reserve one call (or agent session) on `tier`, raising BudgetExceeded if over limit."""
        self.check_wall(tier)
        tcfg = self._tier_cfg(tier)
        usage = self._usage[tier]
        if tcfg is not None:
            calls_lim = self._effective_limit(tcfg.calls, tier)
            if calls_lim is not None and usage.calls + 1 > int(calls_lim):
                raise BudgetExceeded(f"Tier {tier.name} calls budget exceeded ({usage.calls}/{int(calls_lim)})")
            if is_session:
                sess_lim = self._effective_limit(tcfg.sessions, tier)
                if sess_lim is not None and usage.sessions + 1 > int(sess_lim):
                    raise BudgetExceeded(
                        f"Tier {tier.name} sessions budget exceeded ({usage.sessions}/{int(sess_lim)})"
                    )
            tok_lim = self._effective_limit(tcfg.tokens, tier)
            if tok_lim is not None and usage.tokens >= int(tok_lim):
                raise BudgetExceeded(f"Tier {tier.name} token budget exceeded ({usage.tokens}/{int(tok_lim)})")
        usage.calls += 1
        if is_session:
            usage.sessions += 1

    def record_tokens(self, tier: Tier, tokens_in: int, tokens_out: int) -> None:
        """Record observed token consumption against `tier`."""
        self._usage[tier].tokens += max(0, int(tokens_in)) + max(0, int(tokens_out))

    def snapshot(self) -> dict[str, dict[str, int]]:
        """Return per-tier usage counters."""
        return {
            t.name: {
                "calls": self._usage[t].calls,
                "tokens": self._usage[t].tokens,
                "sessions": self._usage[t].sessions,
            }
            for t in Tier
        }


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    rank = (len(sorted_vals) - 1) * pct
    lo = int(math.floor(rank))
    hi = int(math.ceil(rank))
    if lo == hi:
        return float(sorted_vals[lo])
    frac = rank - lo
    return float(sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * frac)


def summarize_budget_history(store: "FindingsStore", *, last_n: int = 10) -> dict[str, Any]:
    """Compute per-tier calls/tokens/sessions/wall percentiles from recent runs & receipts."""
    runs = store.list_runs(limit=last_n)
    run_ids = [r["run_id"] for r in runs]
    receipts = store.list_receipts_for_runs(run_ids)

    wall_durations: list[float] = []
    for r in runs:
        s_at = r.get("started_at")
        f_at = r.get("finished_at")
        if s_at and f_at:
            try:
                dt_s = (datetime.fromisoformat(f_at) - datetime.fromisoformat(s_at)).total_seconds()
                if dt_s >= 0:
                    wall_durations.append(dt_s)
            except ValueError:
                pass
    wall_durations.sort()

    per_tier_runs: dict[str, dict[str, dict[str, int]]] = {t.name: {} for t in Tier}
    for rec in receipts:
        t_name = Tier(int(rec["tier"])).name
        rid = str(rec["run_id"])
        bucket = per_tier_runs[t_name].setdefault(rid, {"calls": 0, "tokens": 0, "sessions": 0})
        bucket["calls"] += 1
        bucket["tokens"] += int(rec.get("tokens_in") or 0) + int(rec.get("tokens_out") or 0)
        if rec.get("driver") == "agent_cli":
            bucket["sessions"] += 1

    tier_stats: dict[str, dict[str, Any]] = {}
    for t in Tier:
        buckets = list(per_tier_runs[t.name].values())
        if not buckets:
            continue
        calls = sorted(float(b["calls"]) for b in buckets)
        toks = sorted(float(b["tokens"]) for b in buckets)
        sess = sorted(float(b["sessions"]) for b in buckets)
        tier_stats[t.name] = {
            "runs": len(buckets),
            "calls_p50": round(_percentile(calls, 0.50), 1),
            "calls_p95": round(_percentile(calls, 0.95), 1),
            "calls_max": int(calls[-1]),
            "tokens_p50": round(_percentile(toks, 0.50), 1),
            "tokens_p95": round(_percentile(toks, 0.95), 1),
            "tokens_max": int(toks[-1]),
            "sessions_p95": round(_percentile(sess, 0.95), 1),
            "sessions_max": int(sess[-1]),
        }

    return {
        "target": store.target,
        "runs_analyzed": len(runs),
        "wall_p95_s": round(_percentile(wall_durations, 0.95), 1),
        "wall_max_s": round(max(wall_durations) if wall_durations else 0.0, 1),
        "tiers": tier_stats,
    }


def suggest_budget_toml(summary: dict[str, Any], *, safety_factor: float = 1.5) -> str:
    """Format a ready-to-paste `[budget]` TOML block from observed p95 usage."""
    max_wall = max(600, math.ceil(float(summary.get("wall_p95_s") or 0.0) * safety_factor))
    lines = [
        "[budget]",
        "scale = 1.0",
        f"max_wall_s = {max_wall}",
    ]
    tiers: dict[str, dict[str, Any]] = summary.get("tiers") or {}
    for t_name, st in tiers.items():
        calls_lim = max(10, math.ceil(float(st.get("calls_p95") or 0.0) * safety_factor))
        tok_lim = max(20000, math.ceil(float(st.get("tokens_p95") or 0.0) * safety_factor))
        if t_name == Tier.T3_PUBLIC.name and float(st.get("sessions_p95") or 0.0) > 0:
            sess_lim = max(2, math.ceil(float(st["sessions_p95"]) * safety_factor))
            lines.append(f"{t_name} = {{ calls = {calls_lim}, sessions = {sess_lim}, tokens = {tok_lim} }}")
        else:
            lines.append(f"{t_name} = {{ calls = {calls_lim}, tokens = {tok_lim} }}")
    return "\n".join(lines) + "\n"
