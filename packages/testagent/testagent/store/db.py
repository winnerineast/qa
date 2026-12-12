"""SQLite WAL findings, receipts, and egress ledger store."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from testagent.contracts import (
    ArchMetrics,
    EgressLedgerRecord,
    Finding,
    LifecycleState,
    Receipt,
    RunRecord,
    utc_now_iso,
)
from testagent.paths import get_findings_db_path
from testagent.store.ledger import (
    CAUSAL_MEMORY_DDL,
    LEDGER_TABLES_DDL,
    CausalMemoryStatus,
    CausalOutcomeClass,
    DeadEndCheckResult,
    InvariantEvalResult,
    LedgerPruneResult,
    OracleType,
)
from testagent.store.ledger import (
    check_dead_end as ledger_check_dead_end,
)
from testagent.store.ledger import (
    detect_causal_provenance_drift as ledger_detect_causal_provenance_drift,
)
from testagent.store.ledger import (
    evaluate_invariant as ledger_evaluate_invariant,
)
from testagent.store.ledger import (
    get_triage_snapshot as ledger_get_triage_snapshot,
)
from testagent.store.ledger import (
    list_adversarial_comparisons as ledger_list_adversarial_comparisons,
)
from testagent.store.ledger import (
    list_causal_memory as ledger_list_causal_memory,
)
from testagent.store.ledger import (
    list_dead_ends as ledger_list_dead_ends,
)
from testagent.store.ledger import (
    list_invariants as ledger_list_invariants,
)
from testagent.store.ledger import (
    prune_ledgers as ledger_prune_ledgers,
)
from testagent.store.ledger import (
    rebaseline_invariant as ledger_rebaseline_invariant,
)
from testagent.store.ledger import (
    record_adversarial_comparison as ledger_record_adversarial_comparison,
)
from testagent.store.ledger import (
    record_causal_memory as ledger_record_causal_memory,
)
from testagent.store.ledger import (
    record_dead_end as ledger_record_dead_end,
)
from testagent.store.ledger import (
    record_triage_snapshot as ledger_record_triage_snapshot,
)
from testagent.store.ledger import (
    record_verified_invariant as ledger_record_verified_invariant,
)

SCHEMA_VERSION = 5

_DDL = """
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    target_sha TEXT NOT NULL,
    since_sha TEXT,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL,
    matrix_hash TEXT NOT NULL,
    run_context_json TEXT
);

CREATE TABLE IF NOT EXISTS findings (
    fingerprint TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    first_seen_run TEXT NOT NULL,
    last_seen_run TEXT NOT NULL,
    status TEXT NOT NULL,
    lifecycle TEXT NOT NULL,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS finding_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT NOT NULL,
    run_id TEXT NOT NULL,
    event TEXT NOT NULL,
    detail TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS receipts (
    receipt_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    endpoint_id TEXT NOT NULL,
    tier INTEGER NOT NULL,
    model TEXT NOT NULL,
    driver TEXT NOT NULL,
    role TEXT NOT NULL,
    prompt_sha256_16 TEXT NOT NULL,
    latency_ms REAL NOT NULL,
    tokens_in INTEGER NOT NULL,
    tokens_out INTEGER NOT NULL,
    ok INTEGER NOT NULL,
    error_kind TEXT NOT NULL,
    matrix_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS egress_ledger (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    endpoint_id TEXT NOT NULL,
    tier INTEGER NOT NULL,
    matrix_hash TEXT NOT NULL,
    files_sent INTEGER NOT NULL,
    files_denied INTEGER NOT NULL,
    spans_tokenized_by_category_json TEXT NOT NULL,
    audit_result TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS baselines (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT NOT NULL,
    sha TEXT NOT NULL,
    passed INTEGER NOT NULL,
    failed INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ui_coverage_ledger (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT NOT NULL,
    run_id TEXT NOT NULL,
    sha TEXT NOT NULL,
    total_states INTEGER NOT NULL,
    total_edges INTEGER NOT NULL,
    verified_edges INTEGER NOT NULL,
    failed_edges INTEGER NOT NULL,
    regressed_edges INTEGER NOT NULL,
    state_coverage REAL NOT NULL,
    edge_coverage REAL NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ui_baselines (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT NOT NULL,
    sha TEXT NOT NULL,
    route TEXT NOT NULL,
    viewport TEXT NOT NULL,
    screenshot_path TEXT NOT NULL,
    pixel_sha256_16 TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS arch_baselines (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT NOT NULL,
    run_id TEXT NOT NULL,
    sha TEXT NOT NULL,
    total_modules INTEGER NOT NULL,
    total_internal_edges INTEGER NOT NULL,
    cycle_count INTEGER NOT NULL,
    layer_violations INTEGER NOT NULL,
    duplicate_clusters INTEGER NOT NULL,
    temporal_couplings INTEGER NOT NULL,
    shallow_modules INTEGER NOT NULL,
    god_modules INTEGER NOT NULL,
    dead_modules INTEGER NOT NULL,
    ssot_drifts INTEGER NOT NULL,
    entropy_score INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
""" + LEDGER_TABLES_DDL + CAUSAL_MEMORY_DDL

_UI_TABLES_DDL = """
CREATE TABLE IF NOT EXISTS ui_coverage_ledger (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT NOT NULL,
    run_id TEXT NOT NULL,
    sha TEXT NOT NULL,
    total_states INTEGER NOT NULL,
    total_edges INTEGER NOT NULL,
    verified_edges INTEGER NOT NULL,
    failed_edges INTEGER NOT NULL,
    regressed_edges INTEGER NOT NULL,
    state_coverage REAL NOT NULL,
    edge_coverage REAL NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ui_baselines (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT NOT NULL,
    sha TEXT NOT NULL,
    route TEXT NOT NULL,
    viewport TEXT NOT NULL,
    screenshot_path TEXT NOT NULL,
    pixel_sha256_16 TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""

_ARCH_TABLES_DDL = """
CREATE TABLE IF NOT EXISTS arch_baselines (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT NOT NULL,
    run_id TEXT NOT NULL,
    sha TEXT NOT NULL,
    total_modules INTEGER NOT NULL,
    total_internal_edges INTEGER NOT NULL,
    cycle_count INTEGER NOT NULL,
    layer_violations INTEGER NOT NULL,
    duplicate_clusters INTEGER NOT NULL,
    temporal_couplings INTEGER NOT NULL,
    shallow_modules INTEGER NOT NULL,
    god_modules INTEGER NOT NULL,
    dead_modules INTEGER NOT NULL,
    ssot_drifts INTEGER NOT NULL,
    entropy_score INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
"""


def _parse_json_object(raw: str | None) -> dict[str, Any] | None:
    if not raw:
        return None
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, dict) else None


class FindingsStore:
    """Zero-content SQLite WAL persistence for runs, findings, receipts, and egress ledger."""

    def __init__(self, target: str, db_path: Path | None = None) -> None:
        self.target = target
        self.db_path = db_path or get_findings_db_path(target)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path))
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _ensure_v5_migration(self) -> None:
        cols = {str(r["name"]) for r in self._conn.execute("PRAGMA table_info(runs)").fetchall()}
        if "run_context_json" not in cols:
            self._conn.execute("ALTER TABLE runs ADD COLUMN run_context_json TEXT")
        self._conn.executescript(CAUSAL_MEMORY_DDL)

    def _init_schema(self) -> None:
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        ver = int(self._conn.execute("PRAGMA user_version").fetchone()[0])
        existing_tables = self._conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
        if ver == 0 and not existing_tables:
            self._conn.executescript(_DDL)
            self._conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            self._conn.commit()
        elif ver == 1:
            self._conn.executescript(_UI_TABLES_DDL)
            self._conn.executescript(_ARCH_TABLES_DDL)
            self._conn.executescript(LEDGER_TABLES_DDL)
            self._ensure_v5_migration()
            self._conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            self._conn.commit()
        elif ver == 2:
            self._conn.executescript(_ARCH_TABLES_DDL)
            self._conn.executescript(LEDGER_TABLES_DDL)
            self._ensure_v5_migration()
            self._conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            self._conn.commit()
        elif ver == 3:
            self._conn.executescript(LEDGER_TABLES_DDL)
            self._ensure_v5_migration()
            self._conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            self._conn.commit()
        elif ver == 4:
            self._ensure_v5_migration()
            self._conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            self._conn.commit()
        elif ver != SCHEMA_VERSION:
            self._conn.close()
            raise ValueError(
                f"Incompatible findings.db schema version {ver} (expected {SCHEMA_VERSION}) at {self.db_path}"
            )

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "FindingsStore":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    def start_run(self, run: RunRecord, *, run_context: Mapping[str, Any] | None = None) -> None:
        ctx_json = json.dumps(dict(run_context), sort_keys=True) if run_context is not None else None
        self._conn.execute(
            "INSERT INTO runs (run_id, target, target_sha, since_sha, started_at, finished_at, status, matrix_hash, run_context_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                run.run_id,
                run.target,
                run.target_sha,
                run.since_sha,
                run.started_at,
                run.finished_at,
                run.status,
                run.matrix_hash,
                ctx_json,
            ),
        )
        self._conn.commit()

    def finish_run(self, run_id: str, status: str) -> None:
        self._conn.execute(
            "UPDATE runs SET finished_at = ?, status = ? WHERE run_id = ?",
            (utc_now_iso(), status, run_id),
        )
        self._conn.commit()

    def upsert_finding(self, finding: Finding, run_id: str) -> str:
        """Insert a new finding or update `last_seen_run` on fingerprint match; returns lifecycle."""
        row = self._conn.execute(
            "SELECT first_seen_run, lifecycle FROM findings WHERE fingerprint = ?",
            (finding.fingerprint,),
        ).fetchone()
        payload = finding.model_dump_json()
        if row is None:
            lifecycle: LifecycleState = "new"
            self._conn.execute(
                "INSERT INTO findings "
                "(fingerprint, target, first_seen_run, last_seen_run, status, lifecycle, severity, category, json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    finding.fingerprint,
                    self.target,
                    run_id,
                    run_id,
                    finding.status,
                    lifecycle,
                    finding.severity,
                    finding.category,
                    payload,
                ),
            )
            self._conn.execute(
                "INSERT INTO finding_events (fingerprint, run_id, event, detail, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (finding.fingerprint, run_id, "created", f"status={finding.status}", utc_now_iso()),
            )
        else:
            lifecycle = row["lifecycle"]
            self._conn.execute(
                "UPDATE findings SET last_seen_run = ?, status = ?, severity = ?, category = ?, json = ? "
                "WHERE fingerprint = ?",
                (run_id, finding.status, finding.severity, finding.category, payload, finding.fingerprint),
            )
            self._conn.execute(
                "INSERT INTO finding_events (fingerprint, run_id, event, detail, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (finding.fingerprint, run_id, "seen", f"status={finding.status}", utc_now_iso()),
            )
        self._conn.commit()
        return lifecycle

    def set_lifecycle(self, fingerprint: str, lifecycle: LifecycleState, run_id: str, detail: str = "") -> None:
        cur = self._conn.execute(
            "UPDATE findings SET lifecycle = ? WHERE fingerprint = ?",
            (lifecycle, fingerprint),
        )
        if cur.rowcount == 0:
            raise KeyError(f"Unknown finding fingerprint: {fingerprint}")
        self._conn.execute(
            "INSERT INTO finding_events (fingerprint, run_id, event, detail, created_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (fingerprint, run_id, f"lifecycle:{lifecycle}", detail, utc_now_iso()),
        )
        self._conn.commit()

    def get_finding_row(self, fingerprint: str) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT fingerprint, target, first_seen_run, last_seen_run, status, lifecycle, severity, category, json "
            "FROM findings WHERE fingerprint = ?",
            (fingerprint,),
        ).fetchone()
        return dict(row) if row is not None else None

    def record_receipt(self, receipt: Receipt) -> None:
        self._conn.execute(
            "INSERT INTO receipts "
            "(receipt_id, run_id, endpoint_id, tier, model, driver, role, prompt_sha256_16, "
            "latency_ms, tokens_in, tokens_out, ok, error_kind, matrix_hash, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                receipt.receipt_id,
                receipt.run_id,
                receipt.endpoint_id,
                int(receipt.tier),
                receipt.model,
                receipt.driver,
                receipt.role,
                receipt.prompt_sha256_16,
                receipt.latency_ms,
                receipt.tokens_in,
                receipt.tokens_out,
                1 if receipt.ok else 0,
                receipt.error_kind,
                receipt.matrix_hash,
                receipt.created_at,
            ),
        )
        self._conn.commit()

    def record_egress(self, entry: EgressLedgerRecord) -> None:
        self._conn.execute(
            "INSERT INTO egress_ledger "
            "(run_id, endpoint_id, tier, matrix_hash, files_sent, files_denied, "
            "spans_tokenized_by_category_json, audit_result, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                entry.run_id,
                entry.endpoint_id,
                int(entry.tier),
                entry.matrix_hash,
                entry.files_sent,
                entry.files_denied,
                json.dumps(entry.spans_tokenized_by_category, sort_keys=True),
                entry.audit_result,
                entry.created_at,
            ),
        )
        self._conn.commit()

    def record_baseline(self, sha: str, passed: int, failed: int) -> None:
        self._conn.execute(
            "INSERT INTO baselines (target, sha, passed, failed, created_at) VALUES (?, ?, ?, ?, ?)",
            (self.target, sha, passed, failed, utc_now_iso()),
        )
        self._conn.commit()

    def last_baseline(self) -> tuple[str, int, int] | None:
        """Return `(sha, passed, failed)` of the most recent recorded baseline, or None."""
        row = self._conn.execute(
            "SELECT sha, passed, failed FROM baselines WHERE target = ? ORDER BY id DESC LIMIT 1",
            (self.target,),
        ).fetchone()
        if row is None:
            return None
        return str(row["sha"]), int(row["passed"]), int(row["failed"])

    def list_egress_for_run(self, run_id: str) -> list[dict[str, Any]]:
        """Return zero-content egress ledger rows for `run_id`."""
        rows = self._conn.execute(
            "SELECT run_id, endpoint_id, tier, matrix_hash, files_sent, files_denied, "
            "spans_tokenized_by_category_json, audit_result, created_at "
            "FROM egress_ledger WHERE run_id = ? ORDER BY id ASC",
            (run_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    def list_findings(
        self,
        *,
        status: str | None = None,
        severity: str | None = None,
        lifecycle: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """Return finding rows filtered optionally by status, severity, or lifecycle."""
        clauses: list[str] = ["target = ?"]
        params: list[Any] = [self.target]
        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        if severity is not None:
            clauses.append("severity = ?")
            params.append(severity)
        if lifecycle is not None:
            clauses.append("lifecycle = ?")
            params.append(lifecycle)
        params.append(max(1, int(limit)))
        sql = (
            "SELECT fingerprint, target, first_seen_run, last_seen_run, status, lifecycle, severity, category, json "
            f"FROM findings WHERE {' AND '.join(clauses)} ORDER BY rowid DESC LIMIT ?"
        )
        rows = self._conn.execute(sql, params).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            item["finding"] = json.loads(item.pop("json"))
            out.append(item)
        return out

    def list_runs(self, *, limit: int = 20) -> list[dict[str, Any]]:
        """Return recent runs for this target ordered newest first."""
        rows = self._conn.execute(
            "SELECT run_id, target, target_sha, since_sha, started_at, finished_at, status, matrix_hash, run_context_json "
            "FROM runs WHERE target = ? ORDER BY started_at DESC LIMIT ?",
            (self.target, max(1, int(limit))),
        ).fetchall()
        return [dict(r) for r in rows]

    def list_receipts_for_runs(self, run_ids: Sequence[str]) -> list[dict[str, Any]]:
        """Return zero-content receipt telemetry rows matching `run_ids`."""
        ids = [str(r) for r in run_ids if r]
        if not ids:
            return []
        placeholders = ", ".join("?" for _ in ids)
        rows = self._conn.execute(
            f"SELECT receipt_id, run_id, endpoint_id, tier, model, driver, role, "
            f"prompt_sha256_16, latency_ms, tokens_in, tokens_out, ok, error_kind, matrix_hash, created_at "
            f"FROM receipts WHERE run_id IN ({placeholders}) ORDER BY created_at ASC",
            ids,
        ).fetchall()
        return [dict(r) for r in rows]

    def record_ui_coverage(
        self,
        *,
        run_id: str,
        sha: str,
        total_states: int,
        total_edges: int,
        verified_edges: int,
        failed_edges: int,
        regressed_edges: int,
        state_coverage: float,
        edge_coverage: float,
    ) -> None:
        self._conn.execute(
            "INSERT INTO ui_coverage_ledger "
            "(target, run_id, sha, total_states, total_edges, verified_edges, failed_edges, "
            "regressed_edges, state_coverage, edge_coverage, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                self.target,
                run_id,
                sha,
                total_states,
                total_edges,
                verified_edges,
                failed_edges,
                regressed_edges,
                state_coverage,
                edge_coverage,
                utc_now_iso(),
            ),
        )
        self._conn.commit()

    def last_ui_coverage(self) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT target, run_id, sha, total_states, total_edges, verified_edges, failed_edges, "
            "regressed_edges, state_coverage, edge_coverage, created_at "
            "FROM ui_coverage_ledger WHERE target = ? ORDER BY id DESC LIMIT 1",
            (self.target,),
        ).fetchone()
        return dict(row) if row is not None else None

    def record_ui_baseline(
        self,
        *,
        sha: str,
        route: str,
        viewport: str,
        screenshot_path: str,
        pixel_sha256_16: str,
    ) -> None:
        self._conn.execute(
            "INSERT INTO ui_baselines "
            "(target, sha, route, viewport, screenshot_path, pixel_sha256_16, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (self.target, sha, route, viewport, screenshot_path, pixel_sha256_16, utc_now_iso()),
        )
        self._conn.commit()

    def last_ui_baseline(self, route: str, viewport: str) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT target, sha, route, viewport, screenshot_path, pixel_sha256_16, created_at "
            "FROM ui_baselines WHERE target = ? AND route = ? AND viewport = ? ORDER BY id DESC LIMIT 1",
            (self.target, route, viewport),
        ).fetchone()
        return dict(row) if row is not None else None

    def record_arch_baseline(
        self,
        *,
        run_id: str,
        sha: str,
        metrics: ArchMetrics,
    ) -> None:
        self._conn.execute(
            "INSERT INTO arch_baselines "
            "(target, run_id, sha, total_modules, total_internal_edges, cycle_count, layer_violations, "
            "duplicate_clusters, temporal_couplings, shallow_modules, god_modules, dead_modules, "
            "ssot_drifts, entropy_score, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                self.target,
                run_id,
                sha,
                metrics.total_modules,
                metrics.total_internal_edges,
                metrics.cycle_count,
                metrics.layer_violations,
                metrics.duplicate_clusters,
                metrics.temporal_couplings,
                metrics.shallow_modules,
                metrics.god_modules,
                metrics.dead_modules,
                metrics.ssot_drifts,
                metrics.entropy_score,
                utc_now_iso(),
            ),
        )
        self._conn.commit()

    def last_arch_baseline(self) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT target, run_id, sha, total_modules, total_internal_edges, cycle_count, "
            "layer_violations, duplicate_clusters, temporal_couplings, shallow_modules, "
            "god_modules, dead_modules, ssot_drifts, entropy_score, created_at "
            "FROM arch_baselines WHERE target = ? ORDER BY id DESC LIMIT 1",
            (self.target,),
        ).fetchone()
        return dict(row) if row is not None else None

    def count_runs(self) -> int:
        row = self._conn.execute("SELECT COUNT(*) FROM runs").fetchone()
        return int(row[0]) if row is not None else 0

    def record_triage_snapshot(
        self,
        *,
        rigor: str,
        traits: Sequence[str],
        confirmed: bool,
        policy_hash: str,
        signals: Mapping[str, Any] | None = None,
    ) -> None:
        ledger_record_triage_snapshot(
            self._conn,
            target=self.target,
            rigor=rigor,
            traits=traits,
            confirmed=confirmed,
            policy_hash=policy_hash,
            signals=signals,
        )

    def get_triage_snapshot(self) -> dict[str, Any] | None:
        return ledger_get_triage_snapshot(self._conn, self.target)

    def record_dead_end(
        self,
        *,
        finding_fingerprint: str,
        hypothesis_hash: str,
        context_hash: str,
        oracle_id: str,
        failure_taxonomy: str,
        commit_sha: str,
        run_id: str,
        ttl_runs: int = 10,
        seen_run_index: int | None = None,
    ) -> str:
        idx = self.count_runs() if seen_run_index is None else seen_run_index
        return ledger_record_dead_end(
            self._conn,
            target=self.target,
            finding_fingerprint=finding_fingerprint,
            hypothesis_hash=hypothesis_hash,
            context_hash=context_hash,
            oracle_id=oracle_id,
            failure_taxonomy=failure_taxonomy,
            commit_sha=commit_sha,
            run_id=run_id,
            ttl_runs=ttl_runs,
            seen_run_index=idx,
        )

    def check_dead_end(
        self,
        *,
        finding_fingerprint: str,
        hypothesis_hash: str,
        current_context_hash: str,
        current_run_index: int | None = None,
    ) -> DeadEndCheckResult:
        idx = self.count_runs() if current_run_index is None else current_run_index
        return ledger_check_dead_end(
            self._conn,
            target=self.target,
            finding_fingerprint=finding_fingerprint,
            hypothesis_hash=hypothesis_hash,
            current_context_hash=current_context_hash,
            current_run_index=idx,
        )

    def list_dead_ends(self, *, status: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        return ledger_list_dead_ends(self._conn, self.target, status=status, limit=limit)

    def record_verified_invariant(
        self,
        *,
        invariant_id: str,
        oracle_type: OracleType,
        oracle_ref: str,
        spec_hash: str,
        last_verified_sha: str,
        confirmed_by: str = "auto",
    ) -> None:
        ledger_record_verified_invariant(
            self._conn,
            invariant_id=invariant_id,
            target=self.target,
            oracle_type=oracle_type,
            oracle_ref=oracle_ref,
            spec_hash=spec_hash,
            last_verified_sha=last_verified_sha,
            confirmed_by=confirmed_by,
        )

    def evaluate_invariant(
        self,
        *,
        invariant_id: str,
        passed: bool,
        current_sha: str,
        current_spec_hash: str,
    ) -> InvariantEvalResult:
        return ledger_evaluate_invariant(
            self._conn,
            target=self.target,
            invariant_id=invariant_id,
            passed=passed,
            current_sha=current_sha,
            current_spec_hash=current_spec_hash,
        )

    def rebaseline_invariant(
        self,
        *,
        invariant_id: str,
        new_spec_hash: str,
        new_sha: str,
        confirmed_by: str = "operator",
    ) -> dict[str, Any]:
        return ledger_rebaseline_invariant(
            self._conn,
            target=self.target,
            invariant_id=invariant_id,
            new_spec_hash=new_spec_hash,
            new_sha=new_sha,
            confirmed_by=confirmed_by,
        )

    def list_invariants(self, *, status: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        return ledger_list_invariants(self._conn, self.target, status=status, limit=limit)

    def prune_ledgers(self) -> LedgerPruneResult:
        return ledger_prune_ledgers(self._conn, self.target)

    def record_adversarial_comparison(
        self,
        *,
        run_id: str,
        candidate_hashes: Sequence[str],
        verdict_code: str,
        flaw_tags: Sequence[str],
        model_tier: int,
        latency_ms: float,
        tokens_in: int,
        tokens_out: int,
    ) -> str:
        return ledger_record_adversarial_comparison(
            self._conn,
            target=self.target,
            run_id=run_id,
            candidate_hashes=candidate_hashes,
            verdict_code=verdict_code,
            flaw_tags=flaw_tags,
            model_tier=model_tier,
            latency_ms=latency_ms,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
        )

    def list_adversarial_comparisons(self, *, limit: int = 50) -> list[dict[str, Any]]:
        return ledger_list_adversarial_comparisons(self._conn, self.target, limit=limit)

    def record_causal_memory(
        self,
        *,
        root_cause_taxonomy: str,
        action_kind: str,
        action_signature_hash: str,
        predicted_effect: str,
        observed_effect: str,
        outcome_class: CausalOutcomeClass,
        scope_predicates: Mapping[str, Any] | None = None,
        observed_delta: Mapping[str, Any] | None = None,
        model_tier: int = 0,
        model_id: str = "unknown",
        bench_spec_hash: str | None = None,
        commit_sha: str = "HEAD",
        run_id: str = "",
        provenance: Mapping[str, Any] | None = None,
        status: CausalMemoryStatus = "active",
    ) -> str:
        return ledger_record_causal_memory(
            self._conn,
            target=self.target,
            root_cause_taxonomy=root_cause_taxonomy,
            action_kind=action_kind,
            action_signature_hash=action_signature_hash,
            scope_predicates=scope_predicates,
            predicted_effect=predicted_effect,
            observed_effect=observed_effect,
            observed_delta=observed_delta,
            outcome_class=outcome_class,
            model_tier=model_tier,
            model_id=model_id,
            bench_spec_hash=bench_spec_hash,
            commit_sha=commit_sha,
            run_id=run_id,
            provenance=provenance,
            status=status,
        )

    def list_causal_memory(
        self,
        *,
        status: str | None = None,
        root_cause_taxonomy: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        return ledger_list_causal_memory(
            self._conn,
            self.target,
            status=status,
            root_cause_taxonomy=root_cause_taxonomy,
            limit=limit,
        )

    def detect_causal_provenance_drift(
        self,
        *,
        current_model_id: str | None = None,
        current_bench_spec_hash: str | None = None,
        mark_drifted: bool = False,
    ) -> dict[str, int]:
        return ledger_detect_causal_provenance_drift(
            self._conn,
            self.target,
            current_model_id=current_model_id,
            current_bench_spec_hash=current_bench_spec_hash,
            mark_drifted=mark_drifted,
        )

    def list_run_replay_events(self, *, limit_runs: int = 200) -> list[dict[str, Any]]:
        """Project chronological completed runs into strictly zero-content replay worlds (no title/evidence)."""
        bounded_limit = max(1, int(limit_runs))
        run_rows = self._conn.execute(
            "SELECT run_id, target_sha, started_at, finished_at, status, run_context_json "
            "FROM runs WHERE target = ? AND status = 'completed' "
            "ORDER BY started_at DESC LIMIT ?",
            (self.target, bounded_limit),
        ).fetchall()
        ordered_runs = list(reversed(run_rows))
        if not ordered_runs:
            return []

        run_ids = [str(r["run_id"]) for r in ordered_runs]
        placeholders = ",".join("?" for _ in run_ids)
        event_rows = self._conn.execute(
            "SELECT fe.run_id, fe.fingerprint, fe.event, f.category, f.severity, f.status, f.lifecycle, "
            "f.json AS finding_json "
            "FROM finding_events fe "
            "JOIN findings f ON fe.fingerprint = f.fingerprint "
            f"WHERE f.target = ? AND fe.event IN ('created', 'seen') AND fe.run_id IN ({placeholders}) "
            "ORDER BY fe.id ASC",
            (self.target, *run_ids),
        ).fetchall()

        events_by_run: dict[str, list[dict[str, Any]]] = {rid: [] for rid in run_ids}
        for er in event_rows:
            parsed_finding = _parse_json_object(er["finding_json"])
            raw_path = parsed_finding.get("path") if parsed_finding is not None else None
            path_val = str(raw_path) if raw_path else None
            events_by_run.setdefault(str(er["run_id"]), []).append(
                {
                    "fingerprint": str(er["fingerprint"]),
                    "event": str(er["event"]),
                    "category": str(er["category"]),
                    "severity": str(er["severity"]),
                    "status": str(er["status"]),
                    "lifecycle": str(er["lifecycle"]),
                    "path": path_val,
                }
            )

        de_rows = self._conn.execute(
            f"SELECT run_id, failure_taxonomy FROM dead_end_attempts WHERE target = ? AND run_id IN ({placeholders})",
            (self.target, *run_ids),
        ).fetchall()
        de_by_run: dict[str, list[str]] = {rid: [] for rid in run_ids}
        for dr in de_rows:
            de_by_run.setdefault(str(dr["run_id"]), []).append(str(dr["failure_taxonomy"]))

        broken_inv_types = [
            str(r["oracle_type"])
            for r in self._conn.execute(
                "SELECT oracle_type FROM verified_invariants WHERE target = ? AND status = 'invariant_broken_needs_decision'",
                (self.target,),
            ).fetchall()
        ]

        worlds: list[dict[str, Any]] = []
        last_idx = len(ordered_runs) - 1
        for idx, r in enumerate(ordered_runs):
            rid = str(r["run_id"])
            worlds.append(
                {
                    "run_id": rid,
                    "target_sha": str(r["target_sha"]),
                    "started_at": str(r["started_at"]),
                    "finished_at": r["finished_at"],
                    "status": str(r["status"]),
                    "run_context": _parse_json_object(r["run_context_json"]),
                    "events": events_by_run.get(rid, []),
                    "dead_end_taxonomies": de_by_run.get(rid, []),
                    "broken_invariant_types": list(broken_inv_types) if idx == last_idx else [],
                }
            )
        return worlds
