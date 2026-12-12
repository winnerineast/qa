"""Offline tests for v1.3 P1 deterministic 1-page Human Comprehension Brief."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from testagent import cli
from testagent.arch import save_arch_map
from testagent.contracts import (
    ArchMap,
    ArchMetrics,
    CommandsConfig,
    Evidence,
    Finding,
    RunRecord,
    TargetProfile,
)
from testagent.feedback import (
    build_comprehension_brief,
    render_comprehension_brief_markdown,
)
from testagent.feedback.mcp_server import McpServer
from testagent.store import FindingsStore


def test_comprehension_brief_five_sections_bounds_decisions_and_zero_content(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    target = "brief_demo"
    prof = TargetProfile(name=target, repo=str(tmp_path), commands=CommandsConfig(full_suite=[], targeted=[]))
    canary = "CANARY_SECRET_USER_QUERY_OR_GOLD_TEXT"

    arch_map = ArchMap(
        target=target,
        target_sha="sha_head",
        metrics=ArchMetrics(total_modules=12, cycle_count=0, layer_violations=0, entropy_score=14),
    )
    save_arch_map(arch_map)

    finding = Finding(
        fingerprint="fp_hi_1",
        probe="static_lint",
        category="bug",
        severity="high",
        title="Null pointer check missing",
        evidence=[Evidence(kind="command_output", detail=canary)],
        status="proven",
        sources=["static_lint"],
        target_sha="sha_head",
    )

    with FindingsStore(target) as store:
        store.start_run(RunRecord(run_id="run_b1", target=target, target_sha="sha_head"))
        store.upsert_finding(finding, "run_b1")
        store.record_arch_baseline(run_id="run_prev", sha="sha_prev", metrics=ArchMetrics(entropy_score=10))
        store.record_verified_invariant(
            invariant_id="inv_rbac",
            oracle_type="ui_route_contract",
            oracle_ref="/admin -> 401",
            spec_hash="sp1",
            last_verified_sha="sha_prev",
        )
        store.evaluate_invariant(
            invariant_id="inv_rbac",
            passed=False,
            current_sha="sha_head",
            current_spec_hash="sp1",
        )
        store.record_dead_end(
            finding_fingerprint="fp_hi_1",
            hypothesis_hash="abcdef1234567890",
            context_hash="ctx123",
            oracle_id="ora1",
            failure_taxonomy="repro_still_failing",
            commit_sha="sha_head",
            run_id="run_b1",
        )
        store.finish_run("run_b1", "completed")

    regressed = [
        {"dataset": "qa.jsonl", "baseline_arm": "a", "candidate_arm": "b", "case_id": f"case_{i:02d}"}
        for i in range(25)
    ]
    compare_doc = {
        "spec_hash": "spec_deadbeef",
        "comparisons": [
            {
                "dataset": "qa.jsonl",
                "baseline_arm": "a",
                "candidate_arm": "b",
                "overall": {"delta": -0.1, "ci_low": -0.2, "ci_high": 0.0, "regressed": 25},
                "by_group": {
                    "healthy": {"delta": -0.05, "ci_low": -0.1, "ci_high": 0.0, "regressed": 2},
                },
                "telemetry": {
                    "latency_p95_ms": {"baseline": 100.0, "candidate": 140.0, "delta": 40.0},
                },
            }
        ],
        "regressed_cases": regressed,
    }

    brief = build_comprehension_brief(target, run_id="run_b1", compare_doc=compare_doc, max_items_per_list=20)
    assert brief.arch_summary["entropy_score"] == 14
    assert brief.arch_summary["entropy_delta"] == 4
    assert brief.invariants_broken == ["inv_rbac"]
    assert len(brief.regressed_case_ids) == 20
    assert brief.regressed_overflow_count == 5
    assert brief.dead_end_active_count == 1
    kinds = {d.kind for d in brief.needs_human_decision}
    assert {
        "confirm_triage",
        "resolve_broken_invariant",
        "inspect_bench_regression",
        "fix_critical_or_high_finding",
    }.issubset(kinds)

    md = render_comprehension_brief_markdown(brief)
    for sec in (
        "## 1. Scope & Architectural Delta",
        "## 2. Invariant Ledger Status",
        "## 3. Benchmark & Group Delta",
        "## 4. Dead-End Warnings Hit",
        "## 5. Needs Human Decision",
    ):
        assert sec in md
    assert "(+5 more)" in md
    assert canary not in md
    assert canary not in brief.model_dump_json()

    # Verify CLI `testagent brief --compare ... --write` and MCP `testagent_comprehension_brief`.
    comp_path = tmp_path / "compare.json"
    comp_path.write_text(json.dumps(compare_doc), encoding="utf-8")
    monkeypatch.setattr("testagent.cli.load_target_profile", lambda _t: prof)

    assert cli.main(["brief", "--target", target, "--compare", str(comp_path), "--write", "--json"]) == 0
    cli_out = json.loads(capsys.readouterr().out)
    assert Path(cli_out["markdown_path"]).is_file()
    assert Path(cli_out["json_path"]).is_file()

    srv = McpServer()
    resp = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "testagent_comprehension_brief",
                "arguments": {"target": target, "compare_path": str(comp_path), "write": True},
            },
        }
    )
    assert resp is not None and not resp["result"]["isError"]
    mcp_payload = json.loads(resp["result"]["content"][0]["text"])
    assert "## 5. Needs Human Decision" in mcp_payload["markdown"]
    assert mcp_payload["brief"]["regressed_overflow_count"] == 5
