"""Offline tests for v1.3 P3 structurally firewalled read-only Process Advisor."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
from pydantic import ValidationError

from testagent import cli
from testagent.contracts import CommandsConfig, Evidence, Finding, RunRecord, TargetProfile
from testagent.feedback import (
    ProcessAdvisorInput,
    StandingVerificationRule,
    analyze_process_history,
    build_comprehension_brief,
    collect_process_aggregates,
    get_standing_rules_path,
    load_standing_rules,
    save_standing_rules,
)
from testagent.feedback.mcp_server import McpServer
from testagent.store import FindingsStore


def _git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "mod.py").write_text("X = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Tester"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)


def test_process_advisor_firewall_and_cold_start() -> None:
    # Physical firewall: raw code/diff/prompt fields are rejected fail-closed.
    with pytest.raises(ValidationError):
        ProcessAdvisorInput(target="t", completed_runs=5, raw_source_code="secret")  # type: ignore[call-arg]

    cold = ProcessAdvisorInput(
        target="cold_t",
        completed_runs=4,
        dead_end_taxonomy_counts={"repro_still_failing": 10},
        finding_taxonomy_counts={"bug": 10},
    )
    report = analyze_process_history(cold, min_runs=5, min_recurrence=3)
    assert report.status == "insufficient_history"
    assert report.proposed_rules == []


def test_process_advisor_lifecycle_retirement_brief_cli_and_mcp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "adv_repo"
    _git_repo(repo)
    target = "advisor_demo"
    prof = TargetProfile(name=target, repo=str(repo), commands=CommandsConfig(full_suite=[], targeted=[]))

    with FindingsStore(target) as store:
        for i in range(5):
            rid = f"run_{i}"
            store.start_run(RunRecord(run_id=rid, target=target, target_sha="sha1"))
            store.finish_run(rid, "completed")
        for i in range(3):
            store.record_dead_end(
                finding_fingerprint=f"fp_{i}",
                hypothesis_hash=f"hyp_{i}",
                context_hash="ctx",
                oracle_id="ora",
                failure_taxonomy="repro_still_failing",
                commit_sha="sha1",
                run_id="run_4",
            )
            store.upsert_finding(
                Finding(
                    fingerprint=f"arch_fp_{i}",
                    probe="arch_audit",
                    category="architecture",
                    severity="medium",
                    title="Duplicate",
                    evidence=[Evidence(kind="code_location", detail="mod.py:1")],
                    status="proven",
                    sources=["arch_audit"],
                    target_sha="sha1",
                ),
                "run_4",
            )
        agg = collect_process_aggregates(store)
        assert agg.completed_runs == 5
        assert agg.dead_end_taxonomy_counts["repro_still_failing"] == 3

    # CLI analyze --save persists `proposed` rules strictly under TESTAGENT_HOME (never target repo).
    monkeypatch.setattr("testagent.cli.load_target_profile", lambda _t: prof)
    assert cli.main(["advisor", "analyze", "--target", target, "--save", "--json"]) == 0
    rep_json = json.loads(capsys.readouterr().out)
    assert rep_json["status"] == "ok"
    assert len(rep_json["proposed_rules"]) == 2
    assert all(r["status"] == "proposed" for r in rep_json["proposed_rules"])
    assert get_standing_rules_path(target).is_file()
    assert (
        subprocess.run(["git", "-C", str(repo), "status", "--porcelain"], check=True, capture_output=True, text=True).stdout
        == ""
    )

    # Human Comprehension Brief automatically surfaces proposed standing rules for sign-off.
    brief = build_comprehension_brief(target)
    review_items = [d for d in brief.needs_human_decision if d.kind == "review_standing_rule"]
    assert len(review_items) == 2

    # CLI approve -> status becomes approved, list shows it, MCP exposes read-only report.
    first_id = rep_json["proposed_rules"][0]["rule_id"]
    assert cli.main(["advisor", "approve", "--target", target, "--id", first_id]) == 0
    assert "status=approved" in capsys.readouterr().out

    assert cli.main(["advisor", "list", "--target", target, "--json"]) == 0
    listed = json.loads(capsys.readouterr().out)
    by_id = {r["rule_id"]: r for r in listed}
    assert by_id[first_id]["status"] == "approved"

    srv = McpServer()
    mcp_resp = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {"name": "testagent_process_advisor", "arguments": {"target": target}},
        }
    )
    assert mcp_resp is not None and not mcp_resp["result"]["isError"]
    mcp_data = json.loads(mcp_resp["result"]["content"][0]["text"])
    assert len(mcp_data["standing_rules"]) == 2

    # Retirement decay: approved rule idle >= 20 runs -> flagged `review_for_retirement` -> CLI `retire`.
    idle_rule = StandingVerificationRule(
        rule_id="rule_idle_1",
        target=target,
        category="escalation",
        trigger_taxonomy="bug",
        action="prioritize_probe_for:bug",
        evidence_count=4,
        status="approved",
        runs_since_last_hit=20,
        created_at="2026-01-01T00:00:00Z",
        updated_at="2026-01-01T00:00:00Z",
    )
    save_standing_rules(target, [idle_rule])
    decay_rep = analyze_process_history(
        ProcessAdvisorInput(target=target, completed_runs=25),
        existing_rules=load_standing_rules(target),
        retirement_idle_runs=20,
    )
    assert decay_rep.retirement_candidates == ["rule_idle_1"]
    assert cli.main(["advisor", "retire", "--target", target, "--id", "rule_idle_1"]) == 0
    assert "status=retired" in capsys.readouterr().out
