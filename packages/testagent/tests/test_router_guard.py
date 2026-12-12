"""Integration tests for TieredRouter + EgressGuard + SpyDriver."""

from __future__ import annotations

from pathlib import Path

import pytest

from testagent.contracts import (
    AuditBlocked,
    BudgetConfig,
    CommandsConfig,
    EgressDenied,
    FilesConfig,
    ModelEndpoint,
    ModelTask,
    TargetProfile,
    Tier,
)
from testagent.gateway import BudgetTracker, TieredRouter
from testagent.gateway.drivers.mock import SpyDriver
from testagent.privacy import EgressAuditor, EgressGuard, FilterPipeline, PermissionMatrix, TokenVault


def test_router_with_real_egress_guard_blocks_client_data_at_t2_and_allows_t0(tmp_path: Path) -> None:
    files = {
        "data/eval_private/secret_notes.txt": "private customer record",
        "pkg/mod.py": "def run_check(x):\n    return x\n",
    }
    prof = TargetProfile(
        name="demo",
        repo=str(tmp_path),
        commands=CommandsConfig(full_suite=["pytest"], targeted=["pytest"]),
        files=FilesConfig(client_data=["data/eval_private/**"]),
    )
    matrix = PermissionMatrix.load()
    with TokenVault("demo", db_path=tmp_path / "v.db", salt=b"g" * 32) as vault:
        pipe = FilterPipeline(matrix=matrix, vault=vault, profile=prof, wordlist_terms=[])
        auditor = EgressAuditor(matrix=matrix, wordlist_terms=[], presidio_model=prof.presidio_model)
        guard = EgressGuard(pipeline=pipe, auditor=auditor, file_reader=files.__getitem__)

        ep_t2 = ModelEndpoint(
            id="ica",
            tier=Tier.T2_ENTERPRISE,
            driver="mock",
            model="ica-m",
            roles=["review"],
            family="ica",
        )
        ep_t0 = ModelEndpoint(
            id="local",
            tier=Tier.T0_LOCAL,
            driver="mock",
            model="gemma",
            roles=["review"],
            family="local",
        )
        spy = SpyDriver(driver_name="mock")

        # T2-only router rejects client_data file before driver is ever called.
        r_t2 = TieredRouter(
            endpoints=[ep_t2],
            drivers={"mock": spy},
            guard=guard,
            budget=BudgetTracker(BudgetConfig()),
        )
        with pytest.raises(EgressDenied):
            r_t2.invoke(ModelTask(role="review", prompt="check", payload_files=["data/eval_private/secret_notes.txt"]))
        assert len(spy.calls) == 0

        # With T0 present, T0 receives it.
        r_both = TieredRouter(
            endpoints=[ep_t0, ep_t2],
            drivers={"mock": spy},
            guard=guard,
            budget=BudgetTracker(BudgetConfig()),
        )
        res = r_both.invoke(
            ModelTask(role="review", prompt="check", payload_files=["data/eval_private/secret_notes.txt"])
        )
        assert res.endpoint_id == "local"
        assert len(spy.calls) == 1

        # AuditBlocked propagates directly and is NOT retried on another endpoint.
        class TamperingGuard:
            def prepare(self, task: ModelTask, endpoint: ModelEndpoint):
                raise AuditBlocked("secret", 1)

        spy2 = SpyDriver(driver_name="mock")
        r_audit = TieredRouter(
            endpoints=[ep_t0, ep_t2],
            drivers={"mock": spy2},
            guard=TamperingGuard(),  # type: ignore[arg-type]
            budget=BudgetTracker(BudgetConfig()),
        )
        with pytest.raises(AuditBlocked):
            r_audit.invoke(ModelTask(role="review", prompt="check"))
        assert len(spy2.calls) == 0
