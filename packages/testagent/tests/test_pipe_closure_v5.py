"""Offline tests for schema v5 causal memory, zero-content replay projection, and closed runtime pipes."""

from __future__ import annotations

import json
import sqlite3
import subprocess
from pathlib import Path

from testagent import cli
from testagent.contracts import Evidence, Finding, RunRecord, Tier
from testagent.feedback import StandingVerificationRule, save_standing_rules
from testagent.probes.base import ProbeOutcome
from testagent.smart import SmartCheckPlan, _sync_verified_invariants, build_smart_plan
from testagent.store import LEDGER_TABLES_DDL, SCHEMA_VERSION, FindingsStore


def _git_init_and_commit(repo: Path, files: dict[str, str], msg: str) -> str:
    is_new = not (repo / ".git").exists()
    repo.mkdir(parents=True, exist_ok=True)
    for rel, txt in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(txt, encoding="utf-8")
    if is_new:
        subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", msg], check=True, capture_output=True)
    return subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()


def test_v4_to_v5_migration_causal_memory_and_drift(tmp_path: Path) -> None:
    db_v4 = tmp_path / "v4.db"
    conn = sqlite3.connect(str(db_v4))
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
        INSERT INTO runs VALUES ('r_v4', 'mig4', 'sha1', NULL, '2026-01-01T00:00:00Z', NULL, 'completed', 'm0');
        """
        + LEDGER_TABLES_DDL
        + "\nPRAGMA user_version = 4;\n"
    )
    conn.close()

    with FindingsStore("mig4", db_path=db_v4) as store:
        assert int(store._conn.execute("PRAGMA user_version").fetchone()[0]) == SCHEMA_VERSION == 5
        cols = {str(r["name"]) for r in store._conn.execute("PRAGMA table_info(runs)").fetchall()}
        assert "run_context_json" in cols
        assert len(store.list_runs()) == 1

        eid = store.record_causal_memory(
            root_cause_taxonomy="architecture",
            action_kind="arch_refactor",
            action_signature_hash="sig_111",
            predicted_effect="helped",
            observed_effect="regressed",
            observed_delta={"entropy_delta": 3},
            outcome_class="regressed",
            model_tier=0,
            model_id="qwen2.5-coder:7b",
            bench_spec_hash="spec_aaa",
            commit_sha="sha1",
            run_id="r_v4",
        )
        rows = store.list_causal_memory(root_cause_taxonomy="architecture")
        assert len(rows) == 1 and rows[0]["entry_id"] == eid
        assert json.loads(rows[0]["provenance_json"])["prediction_mismatch"] is True

        drift = store.detect_causal_provenance_drift(
            current_model_id="gemini-2.5-pro",
            current_bench_spec_hash="spec_bbb",
            mark_drifted=True,
        )
        assert drift == {"total": 1, "cross_model_unverified": 1, "cross_bench_unverified": 1}
        after = store.list_causal_memory()
        assert after[0]["status"] == "cross_model_unverified"


def test_list_run_replay_events_zero_content_firewall(tmp_path: Path) -> None:
    secret_canary = "CANARY_SECRET_TITLE_AND_EVIDENCE_MUST_NOT_LEAK_9911"
    with FindingsStore("replay_fw", db_path=tmp_path / "fw.db") as store:
        store.start_run(
            RunRecord(run_id="r1", target="replay_fw", target_sha="sha1", matrix_hash="m0"),
            run_context={"rigor": "production", "traits": ["code", "arch_fr"]},
        )
        finding = Finding(
            fingerprint="fp_canary_1",
            probe="static_lint",
            severity="high",
            category="bug",
            title=secret_canary,
            path="src/mod.py",
            line_start=12,
            evidence=[Evidence(kind="command_output", detail=secret_canary)],
            status="proven",
            sources=["static_lint"],
            target_sha="sha1",
        )
        store.upsert_finding(finding, "r1")
        store.set_lifecycle("fp_canary_1", "verified_fixed", "r1", "verified")
        store.record_dead_end(
            finding_fingerprint="fp_canary_1",
            hypothesis_hash="h1",
            context_hash="c1",
            oracle_id="pytest",
            failure_taxonomy="repro_still_failing",
            commit_sha="sha1",
            run_id="r1",
            seen_run_index=1,
        )
        store.finish_run("r1", "completed")

        worlds = store.list_run_replay_events()
        serialized = json.dumps(worlds)
        assert secret_canary not in serialized
        assert len(worlds) == 1
        assert worlds[0]["run_context"] == {"rigor": "production", "traits": ["code", "arch_fr"]}
        assert worlds[0]["dead_end_taxonomies"] == ["repro_still_failing"]
        ev = worlds[0]["events"][0]
        assert ev == {
            "fingerprint": "fp_canary_1",
            "event": "created",
            "category": "bug",
            "severity": "high",
            "status": "proven",
            "lifecycle": "verified_fixed",
            "path": "src/mod.py",
        }


def test_smart_check_closes_triage_invariants_and_standing_rules_pipes(tmp_path: Path) -> None:
    repo = tmp_path / "pipe_prod_repo"
    _git_init_and_commit(
        repo,
        {
            "pyproject.toml": "[project]\nname='pipeprod'\n",
            ".github/workflows/ci.yml": "name: ci\non: [push]\n",
            "pkg/__init__.py": "",
            "pkg/a.py": "def fa():\n    return 1\n",
            "sub/__init__.py": "",
            "sub/b.py": "from pkg.a import fa\ndef fb():\n    return fa()\n",
            "api/__init__.py": "",
            "api/c.py": "from sub.b import fb\ndef fc():\n    return fb()\n",
            "tests/test_ok.py": "def test_pass():\n    assert True\n",
        },
        "clean baseline",
    )

    assert cli.main(["plan", str(repo), "--rigor", "production", "--confirm"]) == 0

    now = "2026-01-01T00:00:00+00:00"
    save_standing_rules(
        "pipe_prod_repo",
        [
            StandingVerificationRule(
                rule_id="rule_arch_guard",
                target="pipe_prod_repo",
                category="arch_threshold",
                trigger_taxonomy="arch_cycle",
                action="prioritize_probe_for:architecture",
                evidence_count=3,
                status="approved",
                created_at=now,
                updated_at=now,
            )
        ],
    )

    _, plan = build_smart_plan(str(repo), mode="quick")
    assert "rule_arch_guard" in plan.active_standing_rules
    assert "arch_audit" in plan.probes

    rc1 = cli.main(["check", str(repo), "--mode", "quick"])
    assert rc1 == 0
    with FindingsStore("pipe_prod_repo") as store:
        snap = store.get_triage_snapshot()
        assert snap is not None and snap["rigor"] == "production" and snap["confirmed"] is True
        runs = store.list_runs()
        assert runs[0]["run_context_json"] is not None
        invs = {r["invariant_id"]: r for r in store.list_invariants()}
        assert invs["arch:core_invariants"]["status"] == "active"
        worlds = store.list_run_replay_events()
        assert len(worlds) == 1 and worlds[0]["run_context"]["rigor"] == "production"

    from testagent.feedback import load_standing_rules

    rule_after_1 = load_standing_rules("pipe_prod_repo")[0]
    assert rule_after_1.hits_since_approval == 0 and rule_after_1.runs_since_last_hit == 1

    _git_init_and_commit(
        repo,
        {"pkg/a.py": "from sub.b import fb\ndef fa():\n    return 1\n"},
        "introduce cycle",
    )
    cli.main(["check", str(repo), "--mode", "quick"])
    with FindingsStore("pipe_prod_repo") as store:
        invs = {r["invariant_id"]: r for r in store.list_invariants()}
        assert invs["arch:core_invariants"]["status"] == "invariant_broken_needs_decision"

    rule_after_2 = load_standing_rules("pipe_prod_repo")[0]
    assert rule_after_2.hits_since_approval == 1 and rule_after_2.runs_since_last_hit == 0


def test_sync_invariants_test_suite_volatile_spec_and_replay_no_lookahead(tmp_path: Path) -> None:
    plan = SmartCheckPlan(
        target="inv_fix_target",
        repo=str(tmp_path),
        profile_path=tmp_path / "profile.toml",
        auto_initialized=False,
        stack="python",
        mode="standard",
        focus="all",
        probes=["test_suite", "ui_smoke"],
        diff_only=False,
        max_tier=Tier.T0_LOCAL,
        playwright_available=False,
        local_ollama_available=False,
        rigor="production",
        traits=["code", "ui"],
    )
    with FindingsStore("inv_fix_target", db_path=tmp_path / "inv.db") as store:
        _sync_verified_invariants(
            store,
            plan,
            [
                ProbeOutcome(
                    probe="test_suite",
                    status="ok",
                    findings=[],
                    summary={"passed": 5, "failed": 0, "duration_s": 0.123},
                ),
                ProbeOutcome(
                    probe="ui_smoke",
                    status="ok",
                    findings=[],
                    summary={"routes_swept": 0},
                ),
            ],
            "sha_a",
        )
        invs_1 = {r["invariant_id"]: r for r in store.list_invariants()}
        assert "tests:suite_pass" in invs_1 and invs_1["tests:suite_pass"]["status"] == "active"
        assert "ui:smoke_contracts" not in invs_1
        spec_1 = invs_1["tests:suite_pass"]["spec_hash"]

        _sync_verified_invariants(
            store,
            plan,
            [
                ProbeOutcome(
                    probe="test_suite",
                    status="ok",
                    findings=[],
                    summary={"passed": 5, "failed": 0, "duration_s": 9.876},
                ),
            ],
            "sha_b",
        )
        invs_2 = {r["invariant_id"]: r for r in store.list_invariants()}
        assert invs_2["tests:suite_pass"]["spec_hash"] == spec_1

        store._conn.execute(
            "UPDATE verified_invariants SET status = 'retired' WHERE invariant_id = 'tests:suite_pass'"
        )
        store._conn.commit()
        _sync_verified_invariants(
            store,
            plan,
            [
                ProbeOutcome(
                    probe="test_suite",
                    status="ok",
                    findings=[],
                    summary={"passed": 5, "failed": 0, "duration_s": 1.0},
                ),
            ],
            "sha_c",
        )
        assert store.list_invariants()[0]["status"] == "retired"

        store._conn.execute(
            "UPDATE verified_invariants SET status = 'active' WHERE invariant_id = 'tests:suite_pass'"
        )
        store._conn.commit()
        store.start_run(RunRecord(run_id="r1", target="inv_fix_target", target_sha="sha_a", matrix_hash="m0"))
        store.finish_run("r1", "completed")
        store.start_run(RunRecord(run_id="r2", target="inv_fix_target", target_sha="sha_b", matrix_hash="m0"))
        store.finish_run("r2", "completed")
        store.evaluate_invariant(
            invariant_id="tests:suite_pass",
            passed=False,
            current_sha="sha_b",
            current_spec_hash=spec_1,
        )
        worlds = store.list_run_replay_events()
        assert len(worlds) == 2
        assert worlds[0]["broken_invariant_types"] == []
        assert worlds[1]["broken_invariant_types"] == ["pytest_nodeid"]
        assert len(store.list_run_replay_events(limit_runs=0)) == 1
