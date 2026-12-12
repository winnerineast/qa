"""Tests for EvidenceGate location validation, cross-family judge, and deduplication."""

from __future__ import annotations

import json
from pathlib import Path

from testagent.contracts import BudgetConfig, Evidence, Finding, ModelEndpoint, Tier
from testagent.evidence import EvidenceGate
from testagent.gateway.budget import BudgetTracker
from testagent.gateway.drivers.mock import SpyDriver
from testagent.gateway.router import PassThroughGuard, TieredRouter


def _mk_finding(
    *,
    fp: str,
    path: str | None = "pkg/mod.py",
    line_start: int | None = 2,
    status: str = "unconfirmed",
    severity: str = "medium",
    sources: list[str] | None = None,
) -> Finding:
    return Finding(
        fingerprint=fp,
        probe="llm_review",
        category="bug",
        severity=severity,  # type: ignore[arg-type]
        title=f"Finding {fp}",
        path=path,
        line_start=line_start,
        line_end=line_start,
        rule_id="bug_check",
        evidence=[Evidence(kind="model_opinion", detail="suspect logic", endpoint_id="rev-a")],
        status=status,  # type: ignore[arg-type]
        sources=sources or ["rev-a"],
        target_sha="abc1234",
    )


def _mk_router(endpoints: list[ModelEndpoint], reply: str) -> TieredRouter:
    driver = SpyDriver(driver_name="mock", reply=reply)
    return TieredRouter(
        endpoints=endpoints,
        drivers={"mock": driver},
        guard=PassThroughGuard(),
        budget=BudgetTracker(BudgetConfig()),
    )


def test_evidence_gate_location_judge_and_dedupe(tmp_path: Path) -> None:
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "mod.py").write_text("line1\nline2\nline3\n", encoding="utf-8")

    judge_ok = ModelEndpoint(
        id="judge-b",
        tier=Tier.T0_LOCAL,
        driver="mock",
        model="m-b",
        roles=["judge"],
        family="anthropic",
        enabled=True,
    )
    router_ok = _mk_router(
        [judge_ok],
        json.dumps({"verdict": "corroborated", "confidence": 0.85, "reason": "Confirmed defect"}),
    )

    fam_map = {"rev-a": "openai", "judge-b": "anthropic"}
    candidates = [
        _mk_finding(fp="bad_file", path="pkg/missing.py", line_start=1),
        _mk_finding(fp="bad_line", path="pkg/mod.py", line_start=99),
        _mk_finding(fp="proven_one", path="pkg/mod.py", line_start=2, status="proven", severity="high"),
        _mk_finding(fp="unconf_same_loc", path="pkg/mod.py", line_start=2, status="unconfirmed", severity="medium"),
        _mk_finding(fp="unconf_line3", path="pkg/mod.py", line_start=3, status="unconfirmed", severity="medium"),
    ]

    kept, summary = EvidenceGate().evaluate(
        candidates,
        exec_dir=tmp_path,
        router=router_ok,
        max_tier=Tier.T0_LOCAL,
        source_families=fam_map,
    )
    assert summary.dropped_bad_location == 2
    assert summary.dropped_uncorroborated == 0
    assert summary.deduped == 1
    assert summary.accepted == 2
    assert summary.proven == 1
    assert summary.corroborated == 1

    by_line = {f.line_start: f for f in kept}
    assert by_line[2].status == "proven"
    assert "judge-b" in by_line[2].sources
    assert by_line[3].status == "corroborated"
    assert len(by_line[3].evidence) == 2

    same_fam_judge = ModelEndpoint(
        id="judge-same",
        tier=Tier.T0_LOCAL,
        driver="mock",
        model="m-same",
        roles=["judge"],
        family="openai",
        enabled=True,
    )
    router_same = _mk_router(
        [same_fam_judge],
        json.dumps({"verdict": "corroborated", "confidence": 0.99, "reason": "Same family"}),
    )
    kept_same, sum_same = EvidenceGate().evaluate(
        [_mk_finding(fp="u1", path="pkg/mod.py", line_start=1)],
        exec_dir=tmp_path,
        router=router_same,
        max_tier=Tier.T0_LOCAL,
        source_families={"rev-a": "openai", "judge-same": "openai"},
    )
    assert kept_same == []
    assert sum_same.dropped_uncorroborated == 1

    router_low = _mk_router(
        [judge_ok],
        json.dumps({"verdict": "corroborated", "confidence": 0.55, "reason": "Weak guess"}),
    )
    kept_low, sum_low = EvidenceGate().evaluate(
        [_mk_finding(fp="u2", path="pkg/mod.py", line_start=1)],
        exec_dir=tmp_path,
        router=router_low,
        max_tier=Tier.T0_LOCAL,
        source_families=fam_map,
    )
    assert kept_low == []
    assert sum_low.dropped_uncorroborated == 1


def test_evidence_gate_omits_raw_snippet_and_honors_min_tier(tmp_path: Path) -> None:
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "mod.py").write_text("SECRET_RAW_SENTINEL = 42\nline2\n", encoding="utf-8")

    judge_t0 = ModelEndpoint(
        id="judge-t0",
        tier=Tier.T0_LOCAL,
        driver="mock",
        model="m-t0",
        roles=["judge"],
        family="local",
        enabled=True,
    )
    judge_t3 = ModelEndpoint(
        id="judge-t3",
        tier=Tier.T3_PUBLIC,
        driver="mock",
        model="m-t3",
        roles=["judge"],
        family="anthropic",
        enabled=True,
    )
    driver = SpyDriver(
        driver_name="mock",
        reply=json.dumps({"verdict": "corroborated", "confidence": 0.9, "reason": "Confirmed"}),
    )
    router = TieredRouter(
        endpoints=[judge_t0, judge_t3],
        drivers={"mock": driver},
        guard=PassThroughGuard(),
        budget=BudgetTracker(BudgetConfig()),
    )

    kept, _ = EvidenceGate().evaluate(
        [_mk_finding(fp="u_t3", path="pkg/mod.py", line_start=1)],
        exec_dir=tmp_path,
        router=router,
        min_tier=Tier.T3_PUBLIC,
        max_tier=Tier.T3_PUBLIC,
        source_families={"rev-a": "openai", "judge-t0": "local", "judge-t3": "anthropic"},
    )
    assert len(kept) == 1
    assert len(driver.calls) == 1
    assert driver.calls[0]["endpoint_id"] == "judge-t3"
    assert driver.calls[0]["payload_files"] == ["pkg/mod.py"]
    assert "SECRET_RAW_SENTINEL" not in driver.calls[0]["prompt"]
