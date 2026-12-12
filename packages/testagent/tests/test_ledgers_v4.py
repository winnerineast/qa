"""Offline tests for v1.3 P0 zero-content dead-end and verified invariants ledgers (schema v4)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from testagent import cli
from testagent.contracts import (
    ArchMetrics,
    CommandsConfig,
    ModelEndpoint,
    RunRecord,
    TargetProfile,
    Tier,
)
from testagent.paths import get_findings_db_path
from testagent.store import (
    SCHEMA_VERSION,
    FindingsStore,
    compute_context_hash,
    compute_hypothesis_hash,
)


def _table_names(db_path: Path) -> set[str]:
    conn = sqlite3.connect(str(db_path))
    try:
        rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
        return {str(r[0]) for r in rows}
    finally:
        conn.close()


def test_schema_v4_migrations_preserve_rows(tmp_path: Path) -> None:
    assert SCHEMA_VERSION == 5

    # Fresh DB creates all v5 tables cleanly.
    with FindingsStore("fresh_v4") as store:
        tabs = _table_names(store.db_path)
        assert {
            "runs",
            "findings",
            "triage_profiles",
            "dead_end_attempts",
            "verified_invariants",
            "adversarial_comparisons",
            "causal_memory_entries",
        }.issubset(tabs)

    # Simulate an existing v3 DB with a run record and verify clean v3 -> v5 upgrade.
    db_v3 = tmp_path / "v3.db"
    conn = sqlite3.connect(str(db_v3))
    conn.executescript(
        """
        CREATE TABLE runs (
            run_id TEXT PRIMARY KEY,
            target TEXT NOT NULL,
            target_sha TEXT NOT NULL,
            since_sha TEXT,
            started_at TEXT NOT NULL,
            finished_at TEXT,
            status TEXT NOT NULL,
            matrix_hash TEXT NOT NULL
        );
        CREATE TABLE arch_baselines (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target TEXT NOT NULL, run_id TEXT NOT NULL, sha TEXT NOT NULL,
            total_modules INTEGER NOT NULL, total_internal_edges INTEGER NOT NULL,
            cycle_count INTEGER NOT NULL, layer_violations INTEGER NOT NULL,
            duplicate_clusters INTEGER NOT NULL, temporal_couplings INTEGER NOT NULL,
            shallow_modules INTEGER NOT NULL, god_modules INTEGER NOT NULL,
            dead_modules INTEGER NOT NULL, ssot_drifts INTEGER NOT NULL,
            entropy_score INTEGER NOT NULL, created_at TEXT NOT NULL
        );
        INSERT INTO runs VALUES ('r_old', 'mig_target', 'abc', NULL, '2026-01-01T00:00:00Z', NULL, 'completed', 'm0');
        PRAGMA user_version = 3;
        """
    )
    conn.close()

    with FindingsStore("mig_target", db_path=db_v3) as store:
        assert int(store._conn.execute("PRAGMA user_version").fetchone()[0]) == SCHEMA_VERSION
        runs = store.list_runs()
        assert len(runs) == 1 and runs[0]["run_id"] == "r_old"
        store.record_arch_baseline(run_id="r_old", sha="abc", metrics=ArchMetrics())
        assert {
            "triage_profiles",
            "dead_end_attempts",
            "verified_invariants",
            "adversarial_comparisons",
            "causal_memory_entries",
        }.issubset(_table_names(db_v3))


def test_dead_end_staleness_ttl_and_zero_content_canary(tmp_path: Path) -> None:
    canary_secret = "CANARY_RAW_DIFF_BODY_DO_NOT_STORE_987654"
    diff_v1 = (
        "--- a/pkg/calc.py\n+++ b/pkg/calc.py\n@@ -1,2 +1,2 @@\n"
        f"# {canary_secret}\n-    return x\n+    return x + 1\n"
    )
    diff_v1_cosmetic = (
        "--- a/pkg/calc.py\n+++ b/pkg/calc.py\n@@ -1,2 +1,2 @@\n"
        "# renamed comment\n-    return x\n+    return   x   +   1\n"
    )
    hyp1 = compute_hypothesis_hash(["pkg/calc.py", "compute"], diff_v1, "pytest:test_calc")
    hyp1_cosmetic = compute_hypothesis_hash(["pkg/calc.py", "compute"], diff_v1_cosmetic, "pytest:test_calc")
    assert hyp1 == hyp1_cosmetic

    ctx1 = compute_context_hash({"pkg/calc.py": "sha_file_v1"}, "pytest:test_calc")
    ctx2 = compute_context_hash({"pkg/calc.py": "sha_file_v2"}, "pytest:test_calc")
    assert ctx1 != ctx2

    with FindingsStore("de_target") as store:
        store.record_dead_end(
            finding_fingerprint="fp_1",
            hypothesis_hash=hyp1,
            context_hash=ctx1,
            oracle_id="pytest:test_calc",
            failure_taxonomy="repro_still_failing",
            commit_sha="sha1",
            run_id="run_1",
            ttl_runs=3,
            seen_run_index=1,
        )

        # Identical context + within TTL -> active_match.
        hit = store.check_dead_end(
            finding_fingerprint="fp_1",
            hypothesis_hash=hyp1_cosmetic,
            current_context_hash=ctx1,
            current_run_index=2,
        )
        assert hit.status == "active_match"
        assert hit.failure_taxonomy == "repro_still_failing"
        assert hit.ttl_remaining == 2

        # Surrounding file change -> automatic stale_context anti-lockout transition.
        stale = store.check_dead_end(
            finding_fingerprint="fp_1",
            hypothesis_hash=hyp1,
            current_context_hash=ctx2,
            current_run_index=2,
        )
        assert stale.status == "stale_context"

        # New dead-end entry inside new context expires cleanly after ttl_runs.
        store.record_dead_end(
            finding_fingerprint="fp_1",
            hypothesis_hash=hyp1,
            context_hash=ctx2,
            oracle_id="pytest:test_calc",
            failure_taxonomy="guardrails_failed",
            commit_sha="sha2",
            run_id="run_2",
            ttl_runs=2,
            seen_run_index=2,
        )
        expired = store.check_dead_end(
            finding_fingerprint="fp_1",
            hypothesis_hash=hyp1,
            current_context_hash=ctx2,
            current_run_index=4,
        )
        assert expired.status == "expired"

        rows = store.list_dead_ends()
        assert {r["status"] for r in rows} == {"stale_context", "expired"}

    raw_db = get_findings_db_path("de_target").read_bytes()
    assert canary_secret.encode("utf-8") not in raw_db


def test_verified_invariants_anti_drift_and_ledger_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    prof = TargetProfile(
        name="inv_cli",
        repo=str(tmp_path),
        commands=CommandsConfig(full_suite=[], targeted=[]),
    )

    with FindingsStore("inv_cli") as store:
        store.record_verified_invariant(
            invariant_id="inv_login_rbac",
            oracle_type="ui_route_contract",
            oracle_ref="/admin -> 401 anonymous",
            spec_hash="spec_v1",
            last_verified_sha="sha_1",
        )
        broken = store.evaluate_invariant(
            invariant_id="inv_login_rbac",
            passed=False,
            current_sha="sha_2",
            current_spec_hash="spec_v1",
        )
        assert broken.status == "invariant_broken_needs_decision"
        assert broken.needs_human_decision is True

        # Also plant an expired dead-end for pruning verification.
        store.record_dead_end(
            finding_fingerprint="fp_prune",
            hypothesis_hash="h_prune",
            context_hash="c_prune",
            oracle_id="ora",
            failure_taxonomy="patch_apply_failed",
            commit_sha="sha_1",
            run_id="r1",
            ttl_runs=1,
            seen_run_index=0,
        )
        assert store.check_dead_end(
            finding_fingerprint="fp_prune",
            hypothesis_hash="h_prune",
            current_context_hash="c_prune",
            current_run_index=1,
        ).status == "expired"

    monkeypatch.setattr("testagent.cli.load_target_profile", lambda _t: prof)

    assert cli.main(["ledger", "list", "--target", "inv_cli", "--json"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert len(listed["dead_ends"]) == 1
    assert len(listed["invariants"]) == 1
    assert listed["invariants"][0]["status"] == "invariant_broken_needs_decision"

    assert (
        cli.main(
            [
                "ledger",
                "rebaseline",
                "--target",
                "inv_cli",
                "--id",
                "inv_login_rbac",
                "--spec-hash",
                "spec_v2",
                "--sha",
                "sha_2",
                "--by",
                "reviewer",
            ]
        )
        == 0
    )
    reb_out = capsys.readouterr().out
    assert "status=active" in reb_out

    assert cli.main(["ledger", "prune", "--target", "inv_cli", "--json"]) == 0
    pruned = json.loads(capsys.readouterr().out)
    assert pruned["dead_ends_removed"] == 1
    assert pruned["invariants_removed"] == 0


def test_fix_loop_records_and_skips_identical_dead_end(tmp_path: Path) -> None:
    from testagent.feedback import run_fix_loop
    from testagent.gateway.budget import BudgetTracker
    from testagent.gateway.router import TieredRouter
    from testagent.privacy import EgressAuditor, EgressGuard, FilterPipeline, PermissionMatrix, TokenVault
    from testagent.sandbox import ExecSandbox
    from tests.test_fix_loop import _init_buggy_repo, _StaticCoderDriver

    _repo, sha, prof, finding = _init_buggy_repo(tmp_path / "de_fix", guard_rc=0)
    bad_diff = (
        "--- a/pkg/calc.py\n+++ b/pkg/calc.py\n@@ -1,2 +1,2 @@\n"
        " def compute_bonus(amount: int) -> int:\n-    return amount\n+    return amount + 99\n"
    )
    reply = json.dumps({"diff": bad_diff, "explanation": "wrong fix"})
    ep = ModelEndpoint(
        id="coder-t0",
        tier=Tier.T0_LOCAL,
        driver="mock",
        model="m",
        roles=["coder"],
        family="mock",
        enabled=True,
    )
    calls = 0

    class _CountingDriver(_StaticCoderDriver):
        def invoke(self, endpoint, task, api_key=None):
            nonlocal calls
            calls += 1
            return super().invoke(endpoint, task, api_key)

    with FindingsStore("fix_demo") as store, TokenVault("fix_demo", db_path=tmp_path / "v.db", salt=b"s" * 32) as vault:
        store.start_run(RunRecord(run_id="r_de", target="fix_demo", target_sha=sha))
        store.upsert_finding(finding, "r_de")
        matrix = PermissionMatrix.load()
        pipe = FilterPipeline(matrix=matrix, vault=vault, profile=prof)
        with ExecSandbox(prof, sha) as sb:
            guard = EgressGuard(
                pipeline=pipe,
                auditor=EgressAuditor(matrix=matrix, wordlist_terms=[]),
                file_reader=lambda rel: (sb / rel).read_text(encoding="utf-8"),
                ledger=store,
                run_id="r_de",
            )
            router = TieredRouter(
                endpoints=[ep],
                drivers={"mock": _CountingDriver(reply)},
                guard=guard,
                budget=BudgetTracker(prof.budget),
                store=store,
                run_id="r_de",
            )
            res = run_fix_loop(
                finding,
                profile=prof,
                exec_dir=sb,
                output_dir=tmp_path / "out",
                router=router,
                rehydrator=None,
                store=store,
                run_id="r_de",
                min_tier=Tier.T0_LOCAL,
                max_tier=Tier.T0_LOCAL,
                max_attempts=2,
            )
            assert calls == 2
            assert res.status == "repro_still_failing"
            assert "dead_end_skipped:" in res.detail
            assert len(store.list_dead_ends(status="active")) == 1
