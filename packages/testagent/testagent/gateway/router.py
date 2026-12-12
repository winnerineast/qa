"""Tiered model router enforcing egress policy, budgets, and downward-only failover."""

from __future__ import annotations

from dataclasses import dataclass, field
import time
from typing import Any, Callable, Protocol, Sequence

from testagent.contracts import (
    EgressDenied,
    ModelEndpoint,
    ModelGatewayError,
    ModelResult,
    ModelTask,
    PolicySkip,
    Receipt,
    Tier,
)
from testagent.gateway.budget import BudgetTracker
from testagent.gateway.drivers.base import Driver, resolve_api_key
from testagent.gateway.receipts import build_receipt


@dataclass
class PreparedTask:
    """Result of privacy/egress preparation for a specific endpoint."""

    task: ModelTask
    matrix_hash: str = ""
    stats: dict[str, Any] = field(default_factory=dict)


class EgressGuardProtocol(Protocol):
    """Contract between TieredRouter and the privacy egress guard."""

    def prepare(self, task: ModelTask, endpoint: ModelEndpoint) -> PreparedTask:
        """Prepare and audit `task` for `endpoint`, or raise EgressDenied / AuditBlocked."""
        ...


class PassThroughGuard:
    """No-op guard used only in isolated router unit tests."""

    def prepare(self, task: ModelTask, endpoint: ModelEndpoint) -> PreparedTask:
        return PreparedTask(task=task, matrix_hash="passthrough")


class ReceiptSink(Protocol):
    """Optional persistence sink for invocation receipts."""

    def record_receipt(self, receipt: Receipt) -> None:
        ...


class TieredRouter:
    """Routes capability tasks across the 4-tier ladder with strict fail-closed guards."""

    def __init__(
        self,
        *,
        endpoints: Sequence[ModelEndpoint],
        drivers: dict[str, Driver],
        guard: EgressGuardProtocol,
        budget: BudgetTracker,
        store: ReceiptSink | None = None,
        run_id: str = "run_default",
    ) -> None:
        self._endpoints: dict[str, ModelEndpoint] = {ep.id: ep for ep in endpoints}
        self._drivers = dict(drivers)
        self._guard = guard
        self._budget = budget
        self._store = store
        self._run_id = run_id
        self.receipts: list[Receipt] = []

    def _emit_receipt(self, receipt: Receipt) -> None:
        self.receipts.append(receipt)
        if self._store is not None:
            self._store.record_receipt(receipt)

    def candidates(
        self,
        role: str,
        *,
        min_tier: Tier = Tier.T0_LOCAL,
        max_tier: Tier = Tier.T3_PUBLIC,
        exclude_families: Sequence[str] = (),
    ) -> list[ModelEndpoint]:
        """Return enabled endpoints matching `role`, tier bounds, and family exclusions, cheapest first."""
        excluded = set(exclude_families)
        matches = [
            ep
            for ep in self._endpoints.values()
            if ep.enabled
            and role in ep.roles
            and min_tier <= ep.tier <= max_tier
            and ep.family not in excluded
        ]
        matches.sort(key=lambda ep: (int(ep.tier), ep.id))
        return matches

    def _invoke_single_endpoint(self, endpoint: ModelEndpoint, task: ModelTask) -> ModelResult:
        prepared = self._guard.prepare(task, endpoint)
        driver = self._drivers.get(endpoint.driver)
        if driver is None:
            raise ModelGatewayError(
                f"Unknown driver '{endpoint.driver}' for endpoint '{endpoint.id}'",
                endpoint_id=endpoint.id,
                error_kind="unknown_driver",
                retryable=False,
            )

        is_session = endpoint.driver == "agent_cli"
        self._budget.reserve(endpoint.tier, is_session=is_session)
        api_key = resolve_api_key(endpoint.api_key_ref, endpoint.id)

        t0 = time.perf_counter()
        try:
            result = driver.invoke(endpoint, prepared.task, api_key=api_key)
            latency_ms = (time.perf_counter() - t0) * 1000.0
            self._budget.record_tokens(endpoint.tier, result.tokens_in, result.tokens_out)
            self._emit_receipt(
                build_receipt(
                    run_id=self._run_id,
                    endpoint=endpoint,
                    task=prepared.task,
                    latency_ms=latency_ms,
                    result=result,
                    ok=True,
                    matrix_hash=prepared.matrix_hash,
                )
            )
            return result
        except ModelGatewayError as exc:
            latency_ms = (time.perf_counter() - t0) * 1000.0
            self._emit_receipt(
                build_receipt(
                    run_id=self._run_id,
                    endpoint=endpoint,
                    task=prepared.task,
                    latency_ms=latency_ms,
                    ok=False,
                    error_kind=exc.error_kind,
                    matrix_hash=prepared.matrix_hash,
                )
            )
            raise

    def _invoke_with_failover(self, primary: ModelEndpoint, task: ModelTask) -> ModelResult:
        try:
            return self._invoke_single_endpoint(primary, task)
        except ModelGatewayError as primary_err:
            if not primary_err.retryable or not primary.backups:
                raise
            last_err: ModelGatewayError = primary_err
            for backup_id in primary.backups:
                backup = self._endpoints.get(backup_id)
                if backup is None or not backup.enabled:
                    continue
                if backup.tier > primary.tier:
                    # Failover must never climb tiers (MC-19 invariant).
                    self._emit_receipt(
                        build_receipt(
                            run_id=self._run_id,
                            endpoint=backup,
                            task=task,
                            latency_ms=0.0,
                            ok=False,
                            error_kind="backup_tier_violation",
                        )
                    )
                    continue
                try:
                    return self._invoke_single_endpoint(backup, task)
                except ModelGatewayError as b_err:
                    last_err = b_err
                    if not b_err.retryable:
                        raise
            raise last_err

    def invoke(
        self,
        task: ModelTask,
        *,
        endpoint_id: str | None = None,
        max_tier: Tier = Tier.T3_PUBLIC,
    ) -> ModelResult:
        """Execute `task` on an explicit endpoint or the lowest permitted candidate."""
        if endpoint_id is not None:
            ep = self._endpoints.get(endpoint_id)
            if ep is None:
                raise PolicySkip(f"Unknown endpoint '{endpoint_id}'")
            if not ep.enabled:
                raise PolicySkip(f"Endpoint '{endpoint_id}' is disabled")
            if task.role not in ep.roles:
                raise PolicySkip(f"Endpoint '{endpoint_id}' does not support role '{task.role}'")
            if ep.tier < task.min_tier or ep.tier > max_tier:
                raise PolicySkip(
                    f"Endpoint '{endpoint_id}' tier {ep.tier.name} outside [{task.min_tier.name}, {max_tier.name}]"
                )
            if ep.family in set(task.exclude_families):
                raise PolicySkip(f"Endpoint '{endpoint_id}' family '{ep.family}' is excluded")
            return self._invoke_with_failover(ep, task)

        pool = self.candidates(
            task.role,
            min_tier=task.min_tier,
            max_tier=max_tier,
            exclude_families=task.exclude_families,
        )
        if not pool:
            raise PolicySkip(
                f"No enabled endpoint for role '{task.role}' within [{task.min_tier.name}, {max_tier.name}]"
            )

        last_egress_err: EgressDenied | None = None
        last_gateway_err: ModelGatewayError | None = None
        failed_tier: Tier | None = None
        for ep in pool:
            if failed_tier is not None and ep.tier > failed_tier:
                # Pool failover must never climb to a higher tier (MC-19 invariant).
                break
            try:
                return self._invoke_with_failover(ep, task)
            except EgressDenied as exc:
                last_egress_err = exc
                continue
            except ModelGatewayError as exc:
                if not exc.retryable:
                    raise
                last_gateway_err = exc
                failed_tier = ep.tier
                continue
        if last_gateway_err is not None:
            raise last_gateway_err
        assert last_egress_err is not None
        raise last_egress_err

    def invoke_escalating(
        self,
        task: ModelTask,
        accept: Callable[[ModelResult], bool],
        *,
        max_tier: Tier = Tier.T3_PUBLIC,
    ) -> ModelResult:
        """Walk permitted candidates cheapest-first until `accept(result)` returns True."""
        pool = self.candidates(
            task.role,
            min_tier=task.min_tier,
            max_tier=max_tier,
            exclude_families=task.exclude_families,
        )
        if not pool:
            raise PolicySkip(f"No enabled endpoint for escalating role '{task.role}'")

        last_result: ModelResult | None = None
        last_egress_err: EgressDenied | None = None
        for ep in pool:
            try:
                res = self._invoke_with_failover(ep, task)
            except EgressDenied as exc:
                last_egress_err = exc
                continue
            last_result = res
            if accept(res):
                return res
        if last_result is not None:
            return last_result
        assert last_egress_err is not None
        raise last_egress_err
