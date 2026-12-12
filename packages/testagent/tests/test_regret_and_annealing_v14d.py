"""Offline behavioral tests for v1.4-D: Directional Regret queue and L0-annealed FixLoop."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from testagent.contracts import (
    BudgetConfig,
    CommandsConfig,
    Evidence,
    Finding,
    ModelEndpoint,
    ModelResult,
    ModelTask,
    Repro,
    RunRecord,
    TargetProfile,
    Tier,
)
from testagent.feedback import (
    annealed_patch_limits,
    build_comprehension_brief,
    compute_regret_priority,
    count_diff_surface,
    render_comprehension_brief_markdown,
    run_fix_loop,
)
from testagent.gateway.budget import BudgetTracker
from testagent.gateway.router import TieredRouter
from testagent.privacy import EgressAuditor, EgressGuard, FilterPipeline, PermissionMatrix, TokenVault
from testagent.sandbox import ExecSandbox
from testagent.smart import build_smart_plan, render_guided_summary
from testagent.store import FindingsStore


def _init_repo(repo: Path) -> str:
    (repo / "pkg").mkdir(parents=True, exist_ok=True)
    (repo / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "pkg" / "calc.py").write_text("def add(x: int) -> int:\n    return x\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Tester"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)
    return subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()


def test_regret_priority_helper_and_brief_ordering(tmp_path: Path) -> None:
    assert compute_regret_priority(is_broken_invariant=True) == 2
    assert compute_regret_priority(is_bench_regression=True) == 2
    assert compute_regret_priority(is_new_in_run=True) == 2
    assert compute_regret_priority() == 1
    assert compute_regret_priority(is_mastered=True) == 0

    target = "regret_brief_demo"
    canary = "SECRET_RAW_DIFF_CANARY"
    with FindingsStore(target) as store:
        store.start_run(RunRecord(run_id="run_prev", target=target, target_sha="sha0"))
        old_finding = Finding(
            fingerprint="fp_old_critical",
            probe="static_lint",
            category="security",
            severity="critical",
            title="Old critical gap",
            evidence=[Evidence(kind="command_output", detail=canary)],
            status="proven",
            sources=["static_lint"],
            target_sha="sha0",
        )
        store.upsert_finding(old_finding, "run_prev")
        store.record_verified_invariant(
            invariant_id="inv_core",
            oracle_type="pytest_nodeid",
            oracle_ref="tests/test_core.py::test_ok",
            spec_hash="sp1",
            last_verified_sha="sha0",
        )
        store.finish_run("run_prev", "completed")

        store.start_run(RunRecord(run_id="run_cur", target=target, target_sha="sha1"))
        store.upsert_finding(old_finding, "run_cur")
        new_finding = Finding(
            fingerprint="fp_new_high",
            probe="static_lint",
            category="bug",
            severity="high",
            title="New regression in run_cur",
            evidence=[Evidence(kind="command_output", detail=canary)],
            status="proven",
            sources=["static_lint"],
            target_sha="sha1",
        )
        store.upsert_finding(new_finding, "run_cur")
        store.evaluate_invariant(
            invariant_id="inv_core",
            passed=False,
            current_sha="sha1",
            current_spec_hash="sp1",
        )
        store.finish_run("run_cur", "completed")

    compare_doc = {
        "spec_hash": "sp_cmp",
        "comparisons": [
            {
                "dataset": "ds.jsonl",
                "baseline_arm": "a",
                "candidate_arm": "b",
                "overall": {"delta": -0.2, "ci_low": -0.3, "ci_high": -0.1, "regressed": 1},
                "by_group": {},
                "telemetry": {},
            }
        ],
        "regressed_cases": [{"dataset": "ds.jsonl", "baseline_arm": "a", "candidate_arm": "b", "case_id": "c1"}],
    }
    brief = build_comprehension_brief(target, run_id="run_cur", compare_doc=compare_doc)

    # All P2 items (broken invariant, bench regression, newly introduced finding) MUST rank before P1 items.
    priorities = [item.priority for item in brief.needs_human_decision]
    assert priorities == sorted(priorities, reverse=True)
    by_ref = {item.ref_id: item for item in brief.needs_human_decision}
    assert by_ref["inv_core"].priority == 2
    assert by_ref["sp_cmp"].priority == 2
    assert by_ref["fp_new_high"].priority == 2
    assert by_ref["fp_old_critical"].priority == 1
    assert brief.needs_human_decision.index(by_ref["fp_new_high"]) < brief.needs_human_decision.index(
        by_ref["fp_old_critical"]
    )
    assert brief.regret_queue[0]["delta_hurt"] == 1
    assert brief.regret_queue[-1]["delta_gap"] == 1
    assert canary not in json.dumps(brief.regret_queue)
    md = render_comprehension_brief_markdown(brief)
    assert "[P2 resolve_broken_invariant]" in md
    assert "[P1 fix_critical_or_high_finding]" in md


    # Critical gap (`fp_z_crit`) must tie-break ahead of high gap even with lexicographically larger fingerprint.
    old_brief = build_comprehension_brief(target, run_id="run_prev", compare_doc=None)
    old_decisions = [d for d in old_brief.needs_human_decision if d.kind == "fix_critical_or_high_finding"]
    assert all(d.priority == 1 for d in old_decisions)

    with FindingsStore("regret_tie_demo") as store2:
        store2.start_run(RunRecord(run_id="run_tie_1", target="regret_tie_demo", target_sha="sha0b"))
        store2.upsert_finding(
            Finding(
                fingerprint="fp_a_high",
                probe="static_lint",
                category="bug",
                severity="high",
                title="High small fp",
                evidence=[Evidence(kind="command_output", detail="x")],
                status="proven",
                sources=["static_lint"],
                target_sha="sha0b",
            ),
            "run_tie_1",
        )
        store2.upsert_finding(
            Finding(
                fingerprint="fp_z_crit",
                probe="static_lint",
                category="security",
                severity="critical",
                title="Critical large fp",
                evidence=[Evidence(kind="command_output", detail="x")],
                status="proven",
                sources=["static_lint"],
                target_sha="sha0b",
            ),
            "run_tie_1",
        )
        store2.finish_run("run_tie_1", "completed")
    tie_brief = build_comprehension_brief("regret_tie_demo", run_id="run_tie_1", compare_doc=None)
    p1_findings = [
        d.ref_id
        for d in tie_brief.needs_human_decision
        if d.kind == "fix_critical_or_high_finding" and d.priority == 1
    ]
    assert p1_findings.index("fp_z_crit") < p1_findings.index("fp_a_high")


def test_smart_guided_summary_prioritizes_new_p2_findings(tmp_path: Path) -> None:
    repo = tmp_path / "smart_reg_repo"
    _init_repo(repo)
    _prof, plan = build_smart_plan(str(repo), target_name="smart_reg_demo")
    old_crit = Finding(
        fingerprint="fp_old",
        probe="static_lint",
        category="bug",
        severity="critical",
        title="Existing critical",
        evidence=[Evidence(kind="command_output", detail="x")],
        status="proven",
        sources=["static_lint"],
        target_sha="sha",
    )
    new_med = Finding(
        fingerprint="fp_new",
        probe="static_lint",
        category="bug",
        severity="medium",
        title="Freshly introduced regression",
        evidence=[Evidence(kind="command_output", detail="y")],
        status="proven",
        sources=["static_lint"],
        target_sha="sha",
    )
    rendered = render_guided_summary(
        plan,
        run_id="r2",
        outcomes=[],
        findings=[old_crit, new_med],
        report_html=tmp_path / "r.html",
        sarif_path=tmp_path / "r.sarif",
        exit_code=1,
        new_in_run_fingerprints={"fp_new"},
    )
    idx_new = rendered.index("[P2/NEW]")
    idx_old = rendered.index("[fp=fp_old]")
    assert idx_new < idx_old


class _SequenceDriver:
    driver_name = "mock"

    def __init__(self, replies: list[str]) -> None:
        self._replies = list(replies)
        self._idx = 0

    def invoke(self, endpoint: ModelEndpoint, task: ModelTask, api_key: str | None = None) -> ModelResult:
        txt = self._replies[min(self._idx, len(self._replies) - 1)]
        self._idx += 1
        return ModelResult(text=txt, endpoint_id=endpoint.id, tier=endpoint.tier, model="mock-coder-v1")


def test_fix_loop_l0_annealing_exhaustion_and_causal_memory(tmp_path: Path) -> None:
    assert annealed_patch_limits(1, 3, max_files_start=3, max_changed_lines_start=120) == (3, 120)
    assert annealed_patch_limits(2, 3, max_files_start=3, max_changed_lines_start=120) == (2, 80)
    assert annealed_patch_limits(3, 3, max_files_start=3, max_changed_lines_start=120) == (1, 40)

    sample_diff = "--- a/pkg/a.py\n+++ b/pkg/a.py\n@@ -1 +1 @@\n-x\n+y\n--- a/pkg/b.py\n+++ b/pkg/b.py\n@@ -1 +1 @@\n-a\n+b\n"
    assert count_diff_surface(sample_diff) == (2, 4)
    sql_hunk_diff = "--- a/pkg/q.sql\n+++ b/pkg/q.sql\n@@ -1,2 +1,2 @@\n--- old sql comment\n+++ new marker\n SELECT 1;\n"
    assert count_diff_surface(sql_hunk_diff) == (1, 2)

    repo = tmp_path / "anneal_repo"
    sha = _init_repo(repo)
    canary = "RAW_DIFF_CANARY_TOKEN_999"
    prof = TargetProfile(
        name="anneal_demo",
        repo=str(repo),
        commands=CommandsConfig(full_suite=[], targeted=[], guardrails=[]),
    )
    finding = Finding(
        fingerprint="fp_ann_1",
        probe="test_gap",
        category="bug",
        severity="high",
        title="add must increment by 1",
        path="pkg/calc.py",
        line_start=2,
        evidence=[Evidence(kind="command_output", detail=canary)],
        repro=Repro(command=[], test_patch=""),
        status="proven",
        sources=["test_gap"],
        target_sha=sha,
    )
    ep = ModelEndpoint(
        id="local-coder",
        tier=Tier.T0_LOCAL,
        driver="mock",
        model="m",
        roles=["coder"],
        family="local",
        enabled=True,
    )

    # Multi-file bloated diff (> max_files_start=1 -> strictly over L0 cap on all retries) fails closed without git apply.
    bloated_diff = (
        "--- a/pkg/calc.py\n+++ b/pkg/calc.py\n@@ -1,2 +1,2 @@\n def add(x: int) -> int:\n-    return x\n"
        f"+    return x + 1  # {canary}\n"
        "--- a/pkg/extra.py\n+++ b/pkg/extra.py\n@@ -1 +1 @@\n-a\n+b\n"
    )
    minimal_diff = (
        "--- a/pkg/calc.py\n+++ b/pkg/calc.py\n@@ -1,2 +1,2 @@\n def add(x: int) -> int:\n-    return x\n+    return x + 1\n"
    )

    with FindingsStore("anneal_demo") as store, TokenVault("anneal_demo", db_path=tmp_path / "v.db", salt=b"s" * 32) as vault:
        store.start_run(RunRecord(run_id="run_ann_1", target="anneal_demo", target_sha=sha))
        store.upsert_finding(finding, "run_ann_1")
        pipe = FilterPipeline(matrix=PermissionMatrix.load(), vault=vault, profile=prof)
        with ExecSandbox(prof, sha) as exec_dir:
            guard = EgressGuard(
                pipeline=pipe,
                auditor=EgressAuditor(matrix=PermissionMatrix.load()),
                file_reader=lambda rel: (exec_dir / rel).read_text(encoding="utf-8", errors="replace"),
                ledger=store,
                run_id="run_ann_1",
            )
            router_fail = TieredRouter(
                endpoints=[ep],
                drivers={"mock": _SequenceDriver([json.dumps({"diff": bloated_diff, "explanation": "big"})])},
                guard=guard,
                budget=BudgetTracker(BudgetConfig()),
                store=store,
                run_id="run_ann_1",
            )
            res_fail = run_fix_loop(
                finding,
                profile=prof,
                exec_dir=exec_dir,
                output_dir=tmp_path / "out_fail",
                router=router_fail,
                rehydrator=None,
                store=store,
                run_id="run_ann_1",
                max_attempts=2,
                anneal_budget=True,
                max_files_start=1,
                max_changed_lines_start=20,
            )
            assert res_fail.status == "escalated_budget_exhausted"
            assert "annealed_cap_exceeded" in res_fail.detail

            # Retry with first bloated attempt then minimal attempt succeeds and writes `helped` causal memory.
            router_ok = TieredRouter(
                endpoints=[ep],
                drivers={
                    "mock": _SequenceDriver(
                        [
                            json.dumps({"diff": bloated_diff, "explanation": "too broad"}),
                            json.dumps({"diff": minimal_diff, "explanation": "minimal"}),
                        ]
                    )
                },
                guard=guard,
                budget=BudgetTracker(BudgetConfig()),
                store=store,
                run_id="run_ann_1",
            )
            res_ok = run_fix_loop(
                finding,
                profile=prof,
                exec_dir=exec_dir,
                output_dir=tmp_path / "out_ok",
                router=router_ok,
                rehydrator=None,
                store=store,
                run_id="run_ann_1",
                min_tier=Tier.T0_LOCAL,
                max_tier=Tier.T3_PUBLIC,
                max_attempts=2,
                anneal_budget=True,
                max_files_start=1,
                max_changed_lines_start=20,
            )
            assert res_ok.status == "fix_verified_in_sandbox"
            assert res_ok.attempts == 2

        cm_rows = store.list_causal_memory(limit=20)
        assert len(cm_rows) == 2
        outcomes = {row["observed_effect"]: row["outcome_class"] for row in cm_rows}
        assert outcomes["escalated_budget_exhausted"] == "dead_end"
        assert outcomes["fix_verified_in_sandbox"] == "helped"
        assert all(row["model_id"] == "mock-coder-v1" and row["model_tier"] == int(Tier.T0_LOCAL) for row in cm_rows)
        assert canary not in json.dumps(cm_rows)
