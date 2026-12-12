"""Tests for TieredRouter failover, budget scaling/calibration, and family exclusion."""

from __future__ import annotations

import pytest

from testagent.contracts import (
    BudgetConfig,
    BudgetExceeded,
    ModelEndpoint,
    ModelGatewayError,
    ModelTask,
    PolicySkip,
    Tier,
    TierBudgetConfig,
)
from testagent.gateway import BudgetTracker, PassThroughGuard, TieredRouter
from testagent.gateway.drivers.mock import MockDriver, SpyDriver, prompt_sha256_16


def _ep(
    eid: str,
    tier: Tier,
    *,
    driver: str = "mock",
    family: str = "f1",
    roles: list[str] | None = None,
    backups: list[str] | None = None,
) -> ModelEndpoint:
    return ModelEndpoint(
        id=eid,
        tier=tier,
        driver=driver,  # type: ignore[arg-type]
        model=eid,
        roles=roles or ["review", "judge"],  # type: ignore[arg-type]
        family=family,
        backups=backups or [],
    )


def test_5xx_fails_over_to_same_tier_backup_and_4xx_does_not() -> None:
    task = ModelTask(role="review", prompt="check diff")
    ph = prompt_sha256_16(task)
    primary = _ep("p0", Tier.T0_LOCAL, backups=["b0"])
    backup = _ep("b0", Tier.T0_LOCAL)

    drv_5xx = MockDriver(
        {
            ("p0", ph): ModelGatewayError("503", endpoint_id="p0", error_kind="http_5xx", retryable=True),
            ("b0", ph): '{"ok": true}',
        }
    )
    router = TieredRouter(
        endpoints=[primary, backup],
        drivers={"mock": drv_5xx},
        guard=PassThroughGuard(),
        budget=BudgetTracker(BudgetConfig()),
    )
    res = router.invoke(task, endpoint_id="p0")
    assert res.endpoint_id == "b0"
    assert [r.error_kind for r in router.receipts] == ["http_5xx", ""]

    drv_4xx = MockDriver(
        {
            ("p0", ph): ModelGatewayError("401", endpoint_id="p0", error_kind="http_4xx", retryable=False),
            ("b0", ph): '{"ok": true}',
        }
    )
    router2 = TieredRouter(
        endpoints=[primary, backup],
        drivers={"mock": drv_4xx},
        guard=PassThroughGuard(),
        budget=BudgetTracker(BudgetConfig()),
    )
    with pytest.raises(ModelGatewayError) as exc_info:
        router2.invoke(task, endpoint_id="p0")
    assert exc_info.value.error_kind == "http_4xx"
    assert len(router2.receipts) == 1


def test_higher_tier_backup_is_refused() -> None:
    task = ModelTask(role="review", prompt="check diff")
    ph = prompt_sha256_16(task)
    primary = _ep("p0", Tier.T0_LOCAL, backups=["b2"])
    higher = _ep("b2", Tier.T2_ENTERPRISE)
    drv = MockDriver(
        {
            ("p0", ph): ModelGatewayError("down", endpoint_id="p0", error_kind="unreachable", retryable=True),
            ("b2", ph): "SHOULD_NOT_BE_CALLED",
        }
    )
    router = TieredRouter(
        endpoints=[primary, higher],
        drivers={"mock": drv},
        guard=PassThroughGuard(),
        budget=BudgetTracker(BudgetConfig()),
    )
    with pytest.raises(ModelGatewayError):
        router.invoke(task, endpoint_id="p0")
    assert any(r.error_kind == "backup_tier_violation" for r in router.receipts)
    assert [c["endpoint_id"] for c in drv.calls] == ["p0"]


def test_budget_limits_scale_and_calibrate_ceiling() -> None:
    task = ModelTask(role="review", prompt="x")
    ep3 = _ep("t3", Tier.T3_PUBLIC, driver="mock")
    spy = SpyDriver(driver_name="mock")

    # Base limit = 1 call
    b1 = BudgetTracker(BudgetConfig(scale=1.0, T3_PUBLIC=TierBudgetConfig(calls=1)))
    r1 = TieredRouter(endpoints=[ep3], drivers={"mock": spy}, guard=PassThroughGuard(), budget=b1)
    r1.invoke(task)
    with pytest.raises(BudgetExceeded):
        r1.invoke(task)

    # Scale=2.0 doubles limit -> 2 calls
    b2 = BudgetTracker(BudgetConfig(scale=2.0, T3_PUBLIC=TierBudgetConfig(calls=1)))
    r2 = TieredRouter(endpoints=[ep3], drivers={"mock": spy}, guard=PassThroughGuard(), budget=b2)
    r2.invoke(task)
    r2.invoke(task)
    with pytest.raises(BudgetExceeded):
        r2.invoke(task)

    # Calibrate=True allows 3x for T3 (1 * 1.0 * 3 = 3 calls), stops at 4th
    b3 = BudgetTracker(BudgetConfig(scale=1.0, T3_PUBLIC=TierBudgetConfig(calls=1)), calibrate=True)
    r3 = TieredRouter(endpoints=[ep3], drivers={"mock": spy}, guard=PassThroughGuard(), budget=b3)
    r3.invoke(task)
    r3.invoke(task)
    r3.invoke(task)
    with pytest.raises(BudgetExceeded):
        r3.invoke(task)


def test_exclude_families_honored() -> None:
    ep_a = _ep("a", Tier.T0_LOCAL, driver="mock", family="gemma")
    ep_b = _ep("b", Tier.T2_ENTERPRISE, driver="mock", family="anthropic")
    spy = SpyDriver(driver_name="mock")
    router = TieredRouter(
        endpoints=[ep_a, ep_b],
        drivers={"mock": spy},
        guard=PassThroughGuard(),
        budget=BudgetTracker(BudgetConfig()),
    )
    res = router.invoke(ModelTask(role="judge", prompt="verify", exclude_families=["gemma"]))
    assert res.endpoint_id == "b"

    with pytest.raises(PolicySkip):
        router.invoke(ModelTask(role="judge", prompt="verify", exclude_families=["gemma", "anthropic"]))


def test_same_tier_pool_failover_and_no_tier_climb() -> None:
    task = ModelTask(role="review", prompt="check diff")
    ph = prompt_sha256_16(task)
    ep_a = _ep("agy-t3", Tier.T3_PUBLIC, family="google")
    ep_b = _ep("codex-t3", Tier.T3_PUBLIC, family="openai")

    drv_same = MockDriver(
        {
            ("agy-t3", ph): ModelGatewayError("empty", endpoint_id="agy-t3", error_kind="cli_empty_response", retryable=True),
            ("codex-t3", ph): '{"findings": []}',
        }
    )
    router_same = TieredRouter(
        endpoints=[ep_a, ep_b],
        drivers={"mock": drv_same},
        guard=PassThroughGuard(),
        budget=BudgetTracker(BudgetConfig()),
    )
    res = router_same.invoke(task)
    assert res.endpoint_id == "codex-t3"
    assert [c["endpoint_id"] for c in drv_same.calls] == ["agy-t3", "codex-t3"]

    # Retryable error at T0_LOCAL must NOT climb to T2/T3 pool candidates.
    ep_t0 = _ep("local-t0", Tier.T0_LOCAL, family="local")
    ep_t2 = _ep("ent-t2", Tier.T2_ENTERPRISE, family="anthropic")
    drv_climb = MockDriver(
        {
            ("local-t0", ph): ModelGatewayError("timeout", endpoint_id="local-t0", error_kind="timeout", retryable=True),
            ("ent-t2", ph): "MUST_NOT_CLIMB",
        }
    )
    router_climb = TieredRouter(
        endpoints=[ep_t0, ep_t2],
        drivers={"mock": drv_climb},
        guard=PassThroughGuard(),
        budget=BudgetTracker(BudgetConfig()),
    )
    with pytest.raises(ModelGatewayError) as exc_info:
        router_climb.invoke(task)
    assert exc_info.value.error_kind == "timeout"
    assert [c["endpoint_id"] for c in drv_climb.calls] == ["local-t0"]
