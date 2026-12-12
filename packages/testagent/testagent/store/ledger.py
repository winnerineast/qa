"""Zero-content triage, dead-end, verified invariants, and causal memory ledgers (SCHEMA_VERSION = 5, FR2/infra)."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import uuid
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

DeadEndCheckStatus = Literal["no_match", "active_match", "stale_context", "expired"]
InvariantStatus = Literal["active", "invariant_broken_needs_decision", "rebaselined", "retired"]
OracleType = Literal["pytest_nodeid", "arch_rule", "bench_group_floor", "ui_route_contract"]
CausalOutcomeClass = Literal["helped", "neutral_noise", "regressed", "dead_end"]
CausalMemoryStatus = Literal["active", "cross_model_unverified", "cross_bench_unverified", "retired"]

CAUSAL_MEMORY_DDL = """
CREATE TABLE IF NOT EXISTS causal_memory_entries (
    entry_id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    root_cause_taxonomy TEXT NOT NULL,
    action_kind TEXT NOT NULL,
    action_signature_hash TEXT NOT NULL,
    scope_predicates_json TEXT NOT NULL,
    predicted_effect TEXT NOT NULL,
    observed_effect TEXT NOT NULL,
    observed_delta_json TEXT NOT NULL,
    outcome_class TEXT NOT NULL,
    model_tier INTEGER NOT NULL,
    model_id TEXT NOT NULL,
    bench_spec_hash TEXT,
    commit_sha TEXT NOT NULL,
    run_id TEXT NOT NULL,
    provenance_json TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""

LEDGER_TABLES_DDL = """
CREATE TABLE IF NOT EXISTS triage_profiles (
    target TEXT PRIMARY KEY,
    rigor TEXT NOT NULL,
    traits_json TEXT NOT NULL,
    confirmed INTEGER NOT NULL,
    policy_hash TEXT NOT NULL,
    signals_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dead_end_attempts (
    attempt_id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    finding_fingerprint TEXT NOT NULL,
    hypothesis_hash TEXT NOT NULL,
    context_hash TEXT NOT NULL,
    oracle_id TEXT NOT NULL,
    failure_taxonomy TEXT NOT NULL,
    commit_sha TEXT NOT NULL,
    run_id TEXT NOT NULL,
    ttl_runs INTEGER NOT NULL,
    seen_run_index INTEGER NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS verified_invariants (
    invariant_id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    oracle_type TEXT NOT NULL,
    oracle_ref TEXT NOT NULL,
    spec_hash TEXT NOT NULL,
    last_verified_sha TEXT NOT NULL,
    status TEXT NOT NULL,
    confirmed_by TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS adversarial_comparisons (
    comparison_id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    run_id TEXT NOT NULL,
    candidate_hashes_json TEXT NOT NULL,
    verdict_code TEXT NOT NULL,
    flaw_tags_json TEXT NOT NULL,
    model_tier INTEGER NOT NULL,
    latency_ms REAL NOT NULL,
    tokens_in INTEGER NOT NULL,
    tokens_out INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
"""

_DIFF_HEADER_RE = re.compile(r"^(?:diff --git |index |--- |\+\+\+ |@@ .* @@).*$", re.MULTILINE)
_LINE_COMMENT_RE = re.compile(r"(?:^|\s)(?:#|//).*$", re.MULTILINE)


class DeadEndCheckResult(BaseModel):
    """Explicit outcome of querying `dead_end_attempts` before executing a candidate fix."""

    model_config = ConfigDict(extra="forbid")

    status: DeadEndCheckStatus
    attempt_id: str | None = None
    failure_taxonomy: str | None = None
    ttl_remaining: int = 0


class InvariantEvalResult(BaseModel):
    """Explicit outcome of evaluating a persisted verified invariant on a commit."""

    model_config = ConfigDict(extra="forbid")

    invariant_id: str
    status: InvariantStatus
    needs_human_decision: bool = False
    spec_hash: str


class LedgerPruneResult(BaseModel):
    """Counts of pruned obsolete ledger rows for a target."""

    model_config = ConfigDict(extra="forbid")

    target: str
    dead_ends_removed: int = 0
    invariants_removed: int = 0


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


def _normalize_edit_skeleton(diff_or_skeleton: str) -> str:
    stripped = _DIFF_HEADER_RE.sub("", diff_or_skeleton)
    stripped = _LINE_COMMENT_RE.sub("", stripped)
    tokens: list[str] = []
    for raw_line in stripped.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line[0] in ("+", "-") and len(line) > 1:
            tokens.append(f"{line[0]}:{' '.join(line[1:].split())}")
        else:
            tokens.append(" ".join(line.split()))
    return "\n".join(tokens)


def compute_hypothesis_hash(
    target_symbols: Sequence[str],
    diff_or_edit_skeleton: str,
    oracle_id: str,
) -> str:
    """Hash canonical symbols, normalized edit skeleton, and oracle ID (zero raw payload retained)."""
    payload = json.dumps(
        {
            "symbols": sorted(str(s).strip() for s in target_symbols if str(s).strip()),
            "skeleton": _normalize_edit_skeleton(diff_or_edit_skeleton),
            "oracle_id": oracle_id.strip(),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


def compute_context_hash(file_blob_shas: Mapping[str, str], oracle_signature: str) -> str:
    """Hash sorted touched-file blob digests plus oracle signature for staleness detection."""
    ordered = [[str(k).replace("\\", "/"), str(v)] for k, v in sorted(file_blob_shas.items())]
    payload = json.dumps(
        {"files": ordered, "oracle": oracle_signature.strip()},
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


def record_triage_snapshot(
    conn: sqlite3.Connection,
    *,
    target: str,
    rigor: str,
    traits: Sequence[str],
    confirmed: bool,
    policy_hash: str,
    signals: Mapping[str, Any] | None = None,
) -> None:
    """Upsert zero-content triage snapshot row in `triage_profiles`."""
    conn.execute(
        "INSERT INTO triage_profiles (target, rigor, traits_json, confirmed, policy_hash, signals_json, updated_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT(target) DO UPDATE SET "
        "rigor=excluded.rigor, traits_json=excluded.traits_json, confirmed=excluded.confirmed, "
        "policy_hash=excluded.policy_hash, signals_json=excluded.signals_json, updated_at=excluded.updated_at",
        (
            target,
            rigor,
            json.dumps(list(traits)),
            1 if confirmed else 0,
            policy_hash,
            json.dumps(dict(signals or {}), sort_keys=True),
            _utc_now(),
        ),
    )
    conn.commit()


def get_triage_snapshot(conn: sqlite3.Connection, target: str) -> dict[str, Any] | None:
    """Return latest `triage_profiles` row for target if present."""
    row = conn.execute(
        "SELECT target, rigor, traits_json, confirmed, policy_hash, signals_json, updated_at "
        "FROM triage_profiles WHERE target = ?",
        (target,),
    ).fetchone()
    if row is None:
        return None
    d = dict(row)
    d["traits"] = json.loads(d.pop("traits_json"))
    d["signals"] = json.loads(d.pop("signals_json"))
    d["confirmed"] = bool(d["confirmed"])
    return d


def record_dead_end(
    conn: sqlite3.Connection,
    *,
    target: str,
    finding_fingerprint: str,
    hypothesis_hash: str,
    context_hash: str,
    oracle_id: str,
    failure_taxonomy: str,
    commit_sha: str,
    run_id: str,
    ttl_runs: int = 10,
    seen_run_index: int = 0,
) -> str:
    """Persist a zero-content failed fix/hypothesis attempt and return `attempt_id`."""
    attempt_id = f"de_{uuid.uuid4().hex[:12]}"
    conn.execute(
        "INSERT INTO dead_end_attempts "
        "(attempt_id, target, finding_fingerprint, hypothesis_hash, context_hash, oracle_id, "
        "failure_taxonomy, commit_sha, run_id, ttl_runs, seen_run_index, status, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?)",
        (
            attempt_id,
            target,
            finding_fingerprint,
            hypothesis_hash,
            context_hash,
            oracle_id,
            failure_taxonomy,
            commit_sha,
            run_id,
            max(1, int(ttl_runs)),
            int(seen_run_index),
            _utc_now(),
        ),
    )
    conn.commit()
    return attempt_id


def check_dead_end(
    conn: sqlite3.Connection,
    *,
    target: str,
    finding_fingerprint: str,
    hypothesis_hash: str,
    current_context_hash: str,
    current_run_index: int = 0,
) -> DeadEndCheckResult:
    """Check whether `(target, finding_fingerprint, hypothesis_hash)` matches an active dead end.

    Surrounding code evolution (`context_hash` change) transitions the row to `stale_context` and
    TTL expiry transitions to `expired`, preventing permanent dead-end lockouts.
    """
    row = conn.execute(
        "SELECT attempt_id, context_hash, failure_taxonomy, ttl_runs, seen_run_index "
        "FROM dead_end_attempts "
        "WHERE target = ? AND finding_fingerprint = ? AND hypothesis_hash = ? AND status = 'active' "
        "ORDER BY created_at DESC LIMIT 1",
        (target, finding_fingerprint, hypothesis_hash),
    ).fetchone()
    if row is None:
        return DeadEndCheckResult(status="no_match")

    attempt_id = str(row["attempt_id"])
    seen_idx = int(row["seen_run_index"])
    ttl_runs = int(row["ttl_runs"])
    if int(current_run_index) >= seen_idx + ttl_runs:
        conn.execute("UPDATE dead_end_attempts SET status = 'expired' WHERE attempt_id = ?", (attempt_id,))
        conn.commit()
        return DeadEndCheckResult(
            status="expired",
            attempt_id=attempt_id,
            failure_taxonomy=str(row["failure_taxonomy"]),
            ttl_remaining=0,
        )

    if str(row["context_hash"]) != current_context_hash:
        conn.execute("UPDATE dead_end_attempts SET status = 'stale_context' WHERE attempt_id = ?", (attempt_id,))
        conn.commit()
        return DeadEndCheckResult(
            status="stale_context",
            attempt_id=attempt_id,
            failure_taxonomy=str(row["failure_taxonomy"]),
            ttl_remaining=max(0, seen_idx + ttl_runs - int(current_run_index)),
        )

    return DeadEndCheckResult(
        status="active_match",
        attempt_id=attempt_id,
        failure_taxonomy=str(row["failure_taxonomy"]),
        ttl_remaining=max(0, seen_idx + ttl_runs - int(current_run_index)),
    )


def record_verified_invariant(
    conn: sqlite3.Connection,
    *,
    invariant_id: str,
    target: str,
    oracle_type: OracleType,
    oracle_ref: str,
    spec_hash: str,
    last_verified_sha: str,
    confirmed_by: str = "auto",
) -> None:
    """Register or refresh an `active` zero-content verified invariant row."""
    conn.execute(
        "INSERT INTO verified_invariants "
        "(invariant_id, target, oracle_type, oracle_ref, spec_hash, last_verified_sha, status, confirmed_by, updated_at) "
        "VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?) "
        "ON CONFLICT(invariant_id) DO UPDATE SET "
        "oracle_type=excluded.oracle_type, oracle_ref=excluded.oracle_ref, spec_hash=excluded.spec_hash, "
        "last_verified_sha=excluded.last_verified_sha, status='active', confirmed_by=excluded.confirmed_by, "
        "updated_at=excluded.updated_at",
        (invariant_id, target, oracle_type, oracle_ref, spec_hash, last_verified_sha, confirmed_by, _utc_now()),
    )
    conn.commit()


def evaluate_invariant(
    conn: sqlite3.Connection,
    *,
    target: str,
    invariant_id: str,
    passed: bool,
    current_sha: str,
    current_spec_hash: str,
) -> InvariantEvalResult:
    """Evaluate a verified invariant without silent overwrite on failure."""
    row = conn.execute(
        "SELECT invariant_id, spec_hash, status FROM verified_invariants WHERE target = ? AND invariant_id = ?",
        (target, invariant_id),
    ).fetchone()
    if row is None:
        raise KeyError(f"Unknown invariant '{invariant_id}' for target '{target}'")

    now = _utc_now()
    if passed:
        conn.execute(
            "UPDATE verified_invariants SET status = 'active', last_verified_sha = ?, spec_hash = ?, updated_at = ? "
            "WHERE target = ? AND invariant_id = ?",
            (current_sha, current_spec_hash, now, target, invariant_id),
        )
        conn.commit()
        return InvariantEvalResult(
            invariant_id=invariant_id,
            status="active",
            needs_human_decision=False,
            spec_hash=current_spec_hash,
        )

    conn.execute(
        "UPDATE verified_invariants SET status = 'invariant_broken_needs_decision', updated_at = ? "
        "WHERE target = ? AND invariant_id = ?",
        (now, target, invariant_id),
    )
    conn.commit()
    return InvariantEvalResult(
        invariant_id=invariant_id,
        status="invariant_broken_needs_decision",
        needs_human_decision=True,
        spec_hash=str(row["spec_hash"]),
    )


def rebaseline_invariant(
    conn: sqlite3.Connection,
    *,
    target: str,
    invariant_id: str,
    new_spec_hash: str,
    new_sha: str,
    confirmed_by: str = "operator",
) -> dict[str, Any]:
    """Explicitly confirm intentional evolution of a broken invariant and restore `active` status."""
    row = conn.execute(
        "SELECT invariant_id FROM verified_invariants WHERE target = ? AND invariant_id = ?",
        (target, invariant_id),
    ).fetchone()
    if row is None:
        raise KeyError(f"Unknown invariant '{invariant_id}' for target '{target}'")
    now = _utc_now()
    conn.execute(
        "UPDATE verified_invariants SET spec_hash = ?, last_verified_sha = ?, status = 'active', "
        "confirmed_by = ?, updated_at = ? WHERE target = ? AND invariant_id = ?",
        (new_spec_hash, new_sha, confirmed_by, now, target, invariant_id),
    )
    conn.commit()
    updated = conn.execute(
        "SELECT invariant_id, target, oracle_type, oracle_ref, spec_hash, last_verified_sha, status, confirmed_by, updated_at "
        "FROM verified_invariants WHERE target = ? AND invariant_id = ?",
        (target, invariant_id),
    ).fetchone()
    assert updated is not None
    return dict(updated)


def _query_target_rows(
    conn: sqlite3.Connection,
    *,
    table: Literal["dead_end_attempts", "verified_invariants", "adversarial_comparisons", "causal_memory_entries"],
    order_col: Literal["created_at", "updated_at"],
    target: str,
    status: str | None = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    if table not in ("dead_end_attempts", "verified_invariants", "adversarial_comparisons", "causal_memory_entries"):
        raise ValueError(f"Unsupported ledger table: {table}")
    if order_col not in ("created_at", "updated_at"):
        raise ValueError(f"Unsupported ledger order column: {order_col}")
    if status:
        rows = conn.execute(
            f"SELECT * FROM {table} WHERE target = ? AND status = ? ORDER BY {order_col} DESC LIMIT ?",
            (target, status, limit),
        ).fetchall()
    else:
        rows = conn.execute(
            f"SELECT * FROM {table} WHERE target = ? ORDER BY {order_col} DESC LIMIT ?",
            (target, limit),
        ).fetchall()
    return [dict(r) for r in rows]


def list_dead_ends(conn: sqlite3.Connection, target: str, *, status: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
    """Return zero-content `dead_end_attempts` rows for `target`."""
    return _query_target_rows(conn, table="dead_end_attempts", order_col="created_at", target=target, status=status, limit=limit)


def list_invariants(conn: sqlite3.Connection, target: str, *, status: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
    """Return zero-content `verified_invariants` rows for `target`."""
    return _query_target_rows(conn, table="verified_invariants", order_col="updated_at", target=target, status=status, limit=limit)


def prune_ledgers(conn: sqlite3.Connection, target: str) -> LedgerPruneResult:
    """Remove expired/stale dead-end attempts and retired invariants for `target`."""
    cur_de = conn.execute(
        "DELETE FROM dead_end_attempts WHERE target = ? AND status IN ('expired', 'stale_context')",
        (target,),
    )
    cur_inv = conn.execute(
        "DELETE FROM verified_invariants WHERE target = ? AND status = 'retired'",
        (target,),
    )
    conn.commit()
    return LedgerPruneResult(
        target=target,
        dead_ends_removed=int(cur_de.rowcount or 0),
        invariants_removed=int(cur_inv.rowcount or 0),
    )


def record_adversarial_comparison(
    conn: sqlite3.Connection,
    *,
    target: str,
    run_id: str,
    candidate_hashes: Sequence[str],
    verdict_code: str,
    flaw_tags: Sequence[str],
    model_tier: int,
    latency_ms: float,
    tokens_in: int,
    tokens_out: int,
) -> str:
    """Persist a zero-content `adversarial_comparisons` row and return `comparison_id`."""
    comparison_id = f"cmp_{uuid.uuid4().hex[:12]}"
    conn.execute(
        "INSERT INTO adversarial_comparisons "
        "(comparison_id, target, run_id, candidate_hashes_json, verdict_code, flaw_tags_json, "
        "model_tier, latency_ms, tokens_in, tokens_out, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            comparison_id,
            target,
            run_id,
            json.dumps(list(candidate_hashes)),
            verdict_code,
            json.dumps(list(flaw_tags)),
            int(model_tier),
            float(latency_ms),
            int(tokens_in),
            int(tokens_out),
            _utc_now(),
        ),
    )
    conn.commit()
    return comparison_id


def list_adversarial_comparisons(conn: sqlite3.Connection, target: str, *, limit: int = 50) -> list[dict[str, Any]]:
    """Return zero-content `adversarial_comparisons` rows for `target`."""
    return _query_target_rows(conn, table="adversarial_comparisons", order_col="created_at", target=target, limit=limit)


def record_causal_memory(
    conn: sqlite3.Connection,
    *,
    target: str,
    root_cause_taxonomy: str,
    action_kind: str,
    action_signature_hash: str,
    scope_predicates: Mapping[str, Any] | None = None,
    predicted_effect: str,
    observed_effect: str,
    observed_delta: Mapping[str, Any] | None = None,
    outcome_class: CausalOutcomeClass,
    model_tier: int = 0,
    model_id: str = "unknown",
    bench_spec_hash: str | None = None,
    commit_sha: str = "HEAD",
    run_id: str = "",
    provenance: Mapping[str, Any] | None = None,
    status: CausalMemoryStatus = "active",
) -> str:
    """Persist a zero-content SIM causal memory row grouped by root-cause taxonomy."""
    if outcome_class not in ("helped", "neutral_noise", "regressed", "dead_end"):
        raise ValueError(f"Invalid causal outcome_class: {outcome_class!r}")
    if status not in ("active", "cross_model_unverified", "cross_bench_unverified", "retired"):
        raise ValueError(f"Invalid causal memory status: {status!r}")
    entry_id = f"cm_{uuid.uuid4().hex[:12]}"
    prov_dict = dict(provenance or {})
    if "prediction_mismatch" not in prov_dict:
        prov_dict["prediction_mismatch"] = bool(
            predicted_effect
            and observed_effect
            and predicted_effect != "unknown"
            and predicted_effect != observed_effect
        )
    conn.execute(
        "INSERT INTO causal_memory_entries "
        "(entry_id, target, root_cause_taxonomy, action_kind, action_signature_hash, "
        "scope_predicates_json, predicted_effect, observed_effect, observed_delta_json, "
        "outcome_class, model_tier, model_id, bench_spec_hash, commit_sha, run_id, "
        "provenance_json, status, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            entry_id,
            target,
            root_cause_taxonomy.strip(),
            action_kind.strip(),
            action_signature_hash.strip(),
            json.dumps(dict(scope_predicates or {}), sort_keys=True),
            predicted_effect.strip(),
            observed_effect.strip(),
            json.dumps(dict(observed_delta or {}), sort_keys=True),
            outcome_class,
            int(model_tier),
            model_id.strip() or "unknown",
            bench_spec_hash.strip() if bench_spec_hash else None,
            commit_sha.strip() or "HEAD",
            run_id.strip(),
            json.dumps(prov_dict, sort_keys=True),
            status,
            _utc_now(),
        ),
    )
    conn.commit()
    return entry_id


def list_causal_memory(
    conn: sqlite3.Connection,
    target: str,
    *,
    status: str | None = None,
    root_cause_taxonomy: str | None = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    """Return zero-content `causal_memory_entries` rows for `target`."""
    rows = _query_target_rows(
        conn,
        table="causal_memory_entries",
        order_col="created_at",
        target=target,
        status=status,
        limit=limit,
    )
    if root_cause_taxonomy:
        rows = [r for r in rows if r.get("root_cause_taxonomy") == root_cause_taxonomy]
    return rows


def detect_causal_provenance_drift(
    conn: sqlite3.Connection,
    target: str,
    *,
    current_model_id: str | None = None,
    current_bench_spec_hash: str | None = None,
    mark_drifted: bool = False,
) -> dict[str, int]:
    """Count (and optionally mark) causal memory entries whose model or benchmark provenance shifted."""
    rows = conn.execute(
        "SELECT entry_id, model_id, bench_spec_hash, status FROM causal_memory_entries "
        "WHERE target = ? AND status != 'retired'",
        (target,),
    ).fetchall()
    cross_model = 0
    cross_bench = 0
    model_drift_ids: list[str] = []
    bench_drift_ids: list[str] = []
    norm_model = current_model_id.strip() if current_model_id else ""
    norm_bench = current_bench_spec_hash.strip() if current_bench_spec_hash else ""

    for row in rows:
        r_status = str(row["status"])
        r_model = str(row["model_id"] or "")
        r_bench = str(row["bench_spec_hash"] or "")
        is_model_drift = r_status == "cross_model_unverified" or (
            bool(norm_model) and bool(r_model) and r_model != "unknown" and r_model != norm_model
        )
        is_bench_drift = r_status == "cross_bench_unverified" or (
            bool(norm_bench) and bool(r_bench) and r_bench != norm_bench
        )
        if is_model_drift:
            cross_model += 1
            if r_status == "active":
                model_drift_ids.append(str(row["entry_id"]))
        if is_bench_drift:
            cross_bench += 1
            if r_status == "active":
                bench_drift_ids.append(str(row["entry_id"]))

    if mark_drifted and (model_drift_ids or bench_drift_ids):
        if model_drift_ids:
            placeholders = ",".join("?" for _ in model_drift_ids)
            conn.execute(
                f"UPDATE causal_memory_entries SET status = 'cross_model_unverified' WHERE entry_id IN ({placeholders})",
                model_drift_ids,
            )
        if bench_drift_ids:
            placeholders = ",".join("?" for _ in bench_drift_ids)
            conn.execute(
                f"UPDATE causal_memory_entries SET status = 'cross_bench_unverified' "
                f"WHERE status = 'active' AND entry_id IN ({placeholders})",
                bench_drift_ids,
            )
        conn.commit()

    return {
        "total": len(rows),
        "cross_model_unverified": cross_model,
        "cross_bench_unverified": cross_bench,
    }
