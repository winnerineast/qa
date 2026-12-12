"""Offline behavioral tests for v1.4-B: [iff] scope predicates, max-1 narrowing, and zero-cost advisor replay."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
from pydantic import ValidationError

from testagent import cli
from testagent.contracts import CommandsConfig, Evidence, Finding, RunRecord, TargetProfile
from testagent.feedback import (
    RuleCategory,
    RuleScopePredicates,
    StandingRuleStatus,
    StandingVerificationRule,
    get_standing_rules_path,
    load_standing_rules,
    propose_scope_narrowing,
    replay_standing_rule,
    rule_matches_finding_fields,
    rule_matches_run_context,
    save_standing_rules,
)
from testagent.feedback.mcp_server import McpServer
from testagent.smart import build_smart_plan, run_project_plan
from testagent.store import FindingsStore


def _init_git_repo(repo: Path, *, with_arch: bool = False) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "src").mkdir(exist_ok=True)
    (repo / "src" / "app.py").write_text("def ok() -> int:\n    return 1\n", encoding="utf-8")
    if with_arch:
        (repo / "testagent.arch.toml").write_text("[arch]\nmax_cycles = 0\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Tester"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)


def _make_rule(
    target: str,
    *,
    rule_id: str = "rule_bug_esc",
    category: RuleCategory = "escalation",
    trigger_taxonomy: str = "bug",
    action: str = "prioritize_probe_for:bug",
    status: StandingRuleStatus = "proposed",
    scope: RuleScopePredicates | None = None,
) -> StandingVerificationRule:
    return StandingVerificationRule(
        rule_id=rule_id,
        target=target,
        category=category,
        trigger_taxonomy=trigger_taxonomy,
        action=action,
        evidence_count=4,
        status=status,
        scope_predicates=scope or RuleScopePredicates(),
        created_at="2026-01-01T00:00:00Z",
        updated_at="2026-01-01T00:00:00Z",
    )


def test_standing_rule_scope_toml_roundtrip_and_legacy_compat() -> None:
    target = "scope_roundtrip_demo"
    r1 = _make_rule(
        target,
        rule_id="r_scoped_1",
        scope=RuleScopePredicates(
            rigor_in=["production", "high_risk"],
            required_traits=["code", "arch_fr"],
            path_globs=["src/**"],
            min_severity="high",
        ),
    )
    r2 = _make_rule(
        target,
        rule_id="r_scoped_2",
        category="arch_threshold",
        trigger_taxonomy="architecture",
        action="prioritize_probe_for:architecture",
        scope=RuleScopePredicates(rigor_in=["high_risk"]),
    )
    path = save_standing_rules(target, [r1, r2])
    loaded = load_standing_rules(target)
    assert len(loaded) == 2
    assert loaded[0].scope_predicates.rigor_in == ["production", "high_risk"]
    assert loaded[0].scope_predicates.required_traits == ["code", "arch_fr"]
    assert loaded[0].scope_predicates.path_globs == ["src/**"]
    assert loaded[0].scope_predicates.min_severity == "high"
    assert loaded[1].scope_predicates.rigor_in == ["high_risk"]
    assert loaded[1].scope_predicates.min_severity is None

    # Legacy TOML lacking v1.4-B fields must continue to load cleanly.
    path.write_text(
        '[[rules]]\nrule_id = "legacy_1"\ntarget = "scope_roundtrip_demo"\n'
        'category = "escalation"\ntrigger_taxonomy = "bug"\naction = "prioritize_probe_for:bug"\n'
        'evidence_count = 3\nstatus = "approved"\nhits_since_approval = 1\nruns_since_last_hit = 0\n'
        'created_at = "2026-01-01T00:00:00Z"\nupdated_at = "2026-01-01T00:00:00Z"\n',
        encoding="utf-8",
    )
    legacy = load_standing_rules(target)
    assert len(legacy) == 1
    assert legacy[0].scope_predicates == RuleScopePredicates()
    assert legacy[0].narrowing_revisions == 0
    assert legacy[0].approved_via_override is False

    assert rule_matches_run_context(r1, rigor="production", traits=["code", "arch_fr"]) is True
    assert rule_matches_run_context(r1, rigor="prototype", traits=["code", "arch_fr"]) is False
    assert rule_matches_run_context(r1, rigor="production", traits=["code"]) is False
    assert (
        rule_matches_finding_fields(r1, category="bug", severity="high", path="src/app.py")
        is True
    )
    assert (
        rule_matches_finding_fields(r1, category="bug", severity="medium", path="src/app.py")
        is False
    )
    assert (
        rule_matches_finding_fields(r1, category="bug", severity="critical", path="tests/test_app.py")
        is False
    )


def test_advisor_replay_gate_override_narrowing_and_mcp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "replay_repo"
    _init_git_repo(repo)
    target = "replay_demo"
    prof = TargetProfile(name=target, repo=str(repo), commands=CommandsConfig(full_suite=[], targeted=[]))
    monkeypatch.setattr("testagent.cli.load_target_profile", lambda _t: prof)

    with FindingsStore(target) as store:
        # Run 0 omits run_context to verify fallback counting; Runs 1..4 carry explicit run_context.
        for idx in range(5):
            rid = f"run_{idx}"
            r_ctx = None if idx == 0 else {"rigor": "production", "traits": ["code"]}
            store.start_run(RunRecord(run_id=rid, target=target, target_sha="sha1"), run_context=r_ctx)
            if idx in (1, 2):
                # High precision true hits inside src/core.py (critical/high).
                f_hit = Finding(
                    fingerprint=f"fp_true_{idx}",
                    probe="static_lint",
                    category="bug",
                    severity="high",
                    path="src/core.py",
                    title="Core bug",
                    evidence=[Evidence(kind="code_location", detail="src/core.py:1")],
                    status="proven",
                    sources=["static_lint"],
                    target_sha="sha1",
                )
                store.upsert_finding(f_hit, rid)
            if idx == 3:
                f_hit3 = Finding(
                    fingerprint="fp_true_3",
                    probe="static_lint",
                    category="bug",
                    severity="critical",
                    path="src/core.py",
                    title="Core crash",
                    evidence=[Evidence(kind="code_location", detail="src/core.py:2")],
                    status="proven",
                    sources=["static_lint"],
                    target_sha="sha1",
                )
                store.upsert_finding(f_hit3, rid)
            if idx == 4:
                # 4 false alarms in tests/noise.py dismissed as wont_fix -> drops unfiltered precision to 3/7 = 0.43.
                for j in range(4):
                    f_fa = Finding(
                        fingerprint=f"fp_fa_{j}",
                        probe="static_lint",
                        category="bug",
                        severity="low",
                        path="tests/noise.py",
                        title="Test noise",
                        evidence=[Evidence(kind="code_location", detail="tests/noise.py:1")],
                        status="proven",
                        sources=["static_lint"],
                        target_sha="sha1",
                    )
                    store.upsert_finding(f_fa, rid)
                    store.set_lifecycle(f_fa.fingerprint, "wont_fix", rid, "test_noise")
            store.finish_run(rid, "completed")

        broad_rule = _make_rule(target, rule_id="rule_broad_bug")
        zero_rule = _make_rule(target, rule_id="rule_zero_hit", trigger_taxonomy="nonexistent_tax")
        save_standing_rules(target, [broad_rule, zero_rule])

        rep_broad = replay_standing_rule(store, broad_rule, fallback_rigor="production", fallback_traits=["code"])
        assert rep_broad.passed is False
        assert rep_broad.context_fallback_runs == 1
        assert rep_broad.historical_true_hits == 3
        assert rep_broad.historical_false_alarms == 4
        assert rep_broad.precision_proxy < 0.60
        assert any(r.startswith("low_precision:") for r in rep_broad.reasons)

        # CLI `advisor approve` fails closed when replay rejects and no --force-override is passed.
        assert cli.main(["advisor", "approve", "--target", target, "--id", "rule_broad_bug"]) == 1
        err = capsys.readouterr().err
        assert "Replay gate rejected" in err
        assert next(r for r in load_standing_rules(target) if r.rule_id == "rule_broad_bug").status == "proposed"

        # CLI `advisor replay --json` exposes structured scorecard and returns non-zero on rejected rule.
        assert cli.main(["advisor", "replay", "--target", target, "--id", "rule_broad_bug", "--json"]) == 1
        cli_rep = json.loads(capsys.readouterr().out)
        assert cli_rep[0]["passed"] is False
        assert cli_rep[0]["context_fallback_runs"] == 1

        # MCP `testagent_process_advisor(action="replay")` works read-only without affecting DB.
        srv = McpServer()
        mcp_rep = srv.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 41,
                "method": "tools/call",
                "params": {
                    "name": "testagent_process_advisor",
                    "arguments": {"target": target, "action": "replay", "rule_id": "rule_broad_bug"},
                },
            }
        )
        assert mcp_rep is not None and not mcp_rep["result"]["isError"]
        mcp_payload = json.loads(mcp_rep["result"]["content"][0]["text"])
        assert mcp_payload["reports"][0]["historical_false_alarms"] == 4

        # Max-1 scope narrowing fixes false alarms via `path_globs = ["src/**"]`, making replay pass!
        worlds = store.list_run_replay_events(limit_runs=50)
        narrowed = propose_scope_narrowing(broad_rule, worlds)
        assert narrowed is not None
        assert narrowed.narrowing_revisions == 1
        assert narrowed.scope_predicates.path_globs == ["src/**"]

        # Second narrowing attempt is strictly refused (max 1 revision).
        assert propose_scope_narrowing(narrowed, worlds) is None

        rep_narrowed = replay_standing_rule(store, narrowed, fallback_rigor="production", fallback_traits=["code"])
        assert rep_narrowed.passed is True
        assert rep_narrowed.historical_true_hits == 3
        assert rep_narrowed.historical_false_alarms == 0
        assert rep_narrowed.precision_proxy == 1.0

        # Persist narrowed rule and verify clean approval succeeds without override.
        save_standing_rules(target, [narrowed, zero_rule])
        assert cli.main(["advisor", "replay", "--target", target, "--id", "rule_broad_bug"]) == 0
        _ = capsys.readouterr()
        assert cli.main(["advisor", "approve", "--target", target, "--id", "rule_broad_bug"]) == 0
        assert "status=approved" in capsys.readouterr().out

        # Zero-hit rule cannot pass replay, EXCEPT with explicit audited `--force-override`.
        assert cli.main(["advisor", "approve", "--target", target, "--id", "rule_zero_hit"]) == 1
        _ = capsys.readouterr()
        assert (
            cli.main(
                [
                    "advisor",
                    "approve",
                    "--target",
                    target,
                    "--id",
                    "rule_zero_hit",
                    "--force-override",
                    "--override-reason",
                    "critical_launch_guard",
                ]
            )
            == 0
        )
        assert "override=critical_launch_guard" in capsys.readouterr().out
        reloaded = {r.rule_id: r for r in load_standing_rules(target)}
        assert reloaded["rule_zero_hit"].approved_via_override is True
        assert reloaded["rule_zero_hit"].override_reason == "critical_launch_guard"
        assert get_standing_rules_path(target).is_file()


def test_smart_plan_enforces_standing_rule_iff_predicates(tmp_path: Path) -> None:
    repo = tmp_path / "iff_smart_repo"
    _init_git_repo(repo, with_arch=True)
    target = "iff_smart_demo"
    run_project_plan(str(repo), target_name=target, rigor="prototype", traits="+code,-arch_fr", confirm=True)

    scoped_rule = _make_rule(
        target,
        rule_id="rule_arch_prod_only",
        category="arch_threshold",
        trigger_taxonomy="architecture",
        action="prioritize_probe_for:architecture",
        status="approved",
        scope=RuleScopePredicates(rigor_in=["production"], required_traits=["arch_fr"]),
    )
    save_standing_rules(target, [scoped_rule])

    # Under prototype/-arch_fr, the out-of-scope approved rule MUST NOT activate or inject arch_audit.
    _prof, proto_plan = build_smart_plan(str(repo), target_name=target)
    assert "rule_arch_prod_only" not in proto_plan.active_standing_rules
    assert "arch_audit" not in proto_plan.probes

    # Under production/+arch_fr, the same rule IS in scope and activates!
    _prof2, prod_plan = build_smart_plan(
        str(repo),
        target_name=target,
        rigor="production",
        traits="+code,+arch_fr",
        confirm_triage=True,
    )
    assert "rule_arch_prod_only" in prod_plan.active_standing_rules
    assert "arch_audit" in prod_plan.probes


def test_advisor_guards_invalid_severity_retired_approval_override_clear_and_none_rigor_narrowing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(ValidationError):
        RuleScopePredicates.model_validate({"min_severity": "urgent"})

    repo = tmp_path / "advisor_guards_repo"
    _init_git_repo(repo)
    target = "advisor_guards_demo"
    prof = TargetProfile(name=target, repo=str(repo), commands=CommandsConfig(full_suite=[], targeted=[]))
    monkeypatch.setattr("testagent.cli.load_target_profile", lambda _t: prof)

    with FindingsStore(target) as store:
        # Build 5 runs: 2 with run_context=None (true hits) + 1 production (true hit) + 1 prototype (false alarm) + 1 clean run.
        for idx, r_ctx in enumerate(
            [
                None,
                None,
                {"rigor": "production", "traits": ["code"]},
                {"rigor": "prototype", "traits": ["code"]},
                {"rigor": "production", "traits": ["code"]},
            ]
        ):
            rid = f"run_g_{idx}"
            store.start_run(RunRecord(run_id=rid, target=target, target_sha="sha1"), run_context=r_ctx)
            if idx < 3:
                f_hit = Finding(
                    fingerprint=f"fp_g_hit_{idx}",
                    probe="static_lint",
                    category="bug",
                    severity="high",
                    path="same_dir/a.py",
                    title="Real bug",
                    evidence=[Evidence(kind="code_location", detail="same_dir/a.py:1")],
                    status="proven",
                    sources=["static_lint"],
                    target_sha="sha1",
                )
                store.upsert_finding(f_hit, rid)
            elif idx == 3:
                for j in range(3):
                    f_fa = Finding(
                        fingerprint=f"fp_g_fa_{j}",
                        probe="static_lint",
                        category="bug",
                        severity="high",
                        path="same_dir/b.py",
                        title="Noise bug",
                        evidence=[Evidence(kind="code_location", detail="same_dir/b.py:1")],
                        status="proven",
                        sources=["static_lint"],
                        target_sha="sha1",
                    )
                    store.upsert_finding(f_fa, rid)
                    store.set_lifecycle(f_fa.fingerprint, "wont_fix", rid, "noise")
            store.finish_run(rid, "completed")

        # True hits include None run_context -> narrowing by `rigor_in` MUST refuse to silently drop them.
        worlds = store.list_run_replay_events(limit_runs=20)
        rule_none = _make_rule(target, rule_id="rule_none_ctx")
        assert propose_scope_narrowing(rule_none, worlds) is None

        # Retired rule cannot be approved even with --force-override.
        retired_rule = _make_rule(target, rule_id="rule_retired", status="retired")
        override_rule = _make_rule(
            target,
            rule_id="rule_override_cleared",
            status="approved",
        ).model_copy(update={"approved_via_override": True, "override_reason": "temporary_waiver"})
        save_standing_rules(target, [retired_rule, override_rule])

        assert (
            cli.main(
                [
                    "advisor",
                    "approve",
                    "--target",
                    target,
                    "--id",
                    "rule_retired",
                    "--force-override",
                    "--override-reason",
                    "try",
                ]
            )
            == 1
        )
        assert "Cannot approve retired" in capsys.readouterr().err

        # Re-approving a rule when replay passes clears stale `approved_via_override` and `override_reason`.
        for idx in range(3):
            with FindingsStore(target) as s2:
                s2.set_lifecycle(f"fp_g_fa_{idx}", "verified_fixed", "run_g_3", "confirmed")
        assert cli.main(["advisor", "approve", "--target", target, "--id", "rule_override_cleared"]) == 0
        _ = capsys.readouterr()
        reloaded = {r.rule_id: r for r in load_standing_rules(target)}
        assert reloaded["rule_override_cleared"].approved_via_override is False
        assert reloaded["rule_override_cleared"].override_reason == ""
