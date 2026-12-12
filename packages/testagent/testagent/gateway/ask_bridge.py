"""Delegated privacy-sovereign gateway proxy implementing contracts/gateway-ask.v1."""

from __future__ import annotations

import os
from pathlib import Path
import tempfile
from typing import Any

from testagent.config import load_models_config
from testagent.contracts import (
    AuditBlocked,
    BudgetConfig,
    BudgetExceeded,
    CommandsConfig,
    EgressDenied,
    EgressLedgerRecord,
    ModelEndpoint,
    ModelGatewayError,
    ModelTask,
    PolicySkip,
    Receipt,
    TargetProfile,
    Tier,
    parse_tier,
)
from testagent.gateway.budget import BudgetTracker
from testagent.gateway.drivers.agent_cli import AgentCliDriver
from testagent.gateway.drivers.gh_models import GhModelsDriver
from testagent.gateway.drivers.mock import SpyDriver
from testagent.gateway.drivers.ollama import OllamaDriver
from testagent.gateway.drivers.openai_compat import OpenAICompatDriver
from testagent.gateway.router import TieredRouter
from testagent.paths import get_default_models_example_path, get_models_config_path
from testagent.privacy import (
    EgressAuditor,
    EgressGuard,
    FilterPipeline,
    PermissionMatrix,
    Rehydrator,
    TokenVault,
)

GATEWAY_SCHEMA_VERSION = "gateway-ask.v1"
_VALID_ROLES = {"triage", "review", "judge", "author", "explore", "coder"}


class _InMemoryAuditSink:
    """In-memory sink capturing egress audit and invocation receipt without touching target SQLite."""

    def __init__(self) -> None:
        self.egress_records: list[EgressLedgerRecord] = []
        self.receipts: list[Receipt] = []

    def record_egress(self, rec: EgressLedgerRecord) -> None:
        self.egress_records.append(rec)

    def record_receipt(self, receipt: Receipt) -> None:
        self.receipts.append(receipt)


def _validate_request(payload: dict[str, Any]) -> tuple[Tier, Tier]:
    if not isinstance(payload, dict):
        raise ValueError("Request payload must be a JSON object")
    if payload.get("schema_version") != GATEWAY_SCHEMA_VERSION:
        raise ValueError(f"Unsupported gateway-ask schema_version: {payload.get('schema_version')!r}")

    for field in ("request_id", "task_kind", "prompt_template_id"):
        val = payload.get(field)
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"Missing or empty required field '{field}'")

    role = payload.get("role")
    if role not in _VALID_ROLES:
        raise ValueError(f"Invalid role: {role!r}")

    min_tier = parse_tier(payload.get("min_tier"))
    max_tier = parse_tier(payload.get("max_tier"))
    if min_tier > max_tier:
        raise ValueError(f"min_tier {min_tier.name} exceeds max_tier {max_tier.name}")

    ctx_files = payload.get("context_files")
    if not isinstance(ctx_files, list):
        raise ValueError("context_files must be a list")
    for item in ctx_files:
        if not isinstance(item, dict) or not isinstance(item.get("path"), str) or not item["path"].strip():
            raise ValueError("Each context_files entry requires a non-empty 'path'")

    budget = payload.get("budget")
    if not isinstance(budget, dict):
        raise ValueError("budget must be an object")
    max_tokens = budget.get("max_tokens")
    timeout_sec = budget.get("timeout_sec")
    if not isinstance(max_tokens, int) or isinstance(max_tokens, bool) or max_tokens < 1:
        raise ValueError("budget.max_tokens must be a positive integer")
    if not isinstance(timeout_sec, int) or isinstance(timeout_sec, bool) or timeout_sec < 1:
        raise ValueError("budget.timeout_sec must be a positive integer")

    return min_tier, max_tier


def _build_egress_audit(sink: _InMemoryAuditSink, default_result: str) -> dict[str, Any]:
    if sink.egress_records:
        last = sink.egress_records[-1]
        return {
            "files_sent": last.files_sent,
            "files_denied": last.files_denied,
            "redacted_counts": dict(last.spans_tokenized_by_category),
            "audit_result": last.audit_result,
        }
    return {
        "files_sent": 0,
        "files_denied": 0,
        "redacted_counts": {},
        "audit_result": default_result,
    }


def _response_envelope(
    *,
    request_id: str,
    status: str,
    served_tier: Tier,
    served_model: str,
    egress_audit: dict[str, Any],
    rehydrated_output: str | None = None,
    latency_ms: int = 0,
    tokens_in: int = 0,
    tokens_out: int = 0,
) -> dict[str, Any]:
    resp: dict[str, Any] = {
        "schema_version": GATEWAY_SCHEMA_VERSION,
        "request_id": request_id,
        "status": status,
        "served_tier": served_tier.name,
        "served_model": served_model,
        "egress_audit": egress_audit,
        "latency_ms": max(0, int(latency_ms)),
        "tokens_in": max(0, int(tokens_in)),
        "tokens_out": max(0, int(tokens_out)),
    }
    if rehydrated_output is not None:
        resp["rehydrated_output"] = rehydrated_output
    return resp


def handle_gateway_ask(
    payload: dict[str, Any],
    *,
    endpoints_override: list[ModelEndpoint] | None = None,
    drivers_override: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Execute one privacy-redacted LLM ask request via the 4-tier sovereignty pipeline."""
    min_tier, max_tier = _validate_request(payload)
    request_id = str(payload["request_id"])
    role = str(payload["role"])
    task_kind = str(payload["task_kind"])
    template_id = str(payload["prompt_template_id"])
    budget_cfg = payload["budget"]

    file_map: dict[str, str] = {}
    ordered_paths: list[str] = []
    for item in payload["context_files"]:
        rel = str(item["path"]).strip()
        file_map[rel] = str(item.get("snippet") or "")
        ordered_paths.append(rel)

    matrix = PermissionMatrix.load()
    sink = _InMemoryAuditSink()

    mock_reply = os.environ.get("TESTAGENT_GATEWAY_MOCK_RESPONSE")
    if endpoints_override is not None:
        endpoints = list(endpoints_override)
    elif mock_reply is not None:
        endpoints = [
            ModelEndpoint(
                id="gateway-mock",
                tier=max_tier,
                driver="mock",
                model="mock-gateway",
                roles=[role],
                family="mock",
                timeout_s=float(budget_cfg["timeout_sec"]),
            )
        ]
    else:
        models_path = get_models_config_path()
        if not models_path.exists():
            models_path = get_default_models_example_path()
        endpoints = load_models_config(models_path) if models_path.exists() else []

    if drivers_override is not None:
        drivers = dict(drivers_override)
    else:
        drivers = {
            "ollama": OllamaDriver(),
            "openai_compat": OpenAICompatDriver(),
            "agent_cli": AgentCliDriver(),
            "gh_models": GhModelsDriver(),
        }
        if mock_reply is not None:
            drivers["mock"] = SpyDriver(driver_name="mock", reply=mock_reply)

    with tempfile.TemporaryDirectory(prefix="ta_gw_") as tmp_dir:
        tmp_root = Path(tmp_dir)
        prof = TargetProfile(
            name="gateway-ask",
            repo=str(tmp_root),
            commands=CommandsConfig(full_suite=["true"], targeted=["true"]),
        )
        with TokenVault("gateway-ask", db_path=tmp_root / "vault.db") as vault:
            pipe = FilterPipeline(matrix=matrix, vault=vault, profile=prof, wordlist_terms=[])
            auditor = EgressAuditor(matrix=matrix, wordlist_terms=[], presidio_model=prof.presidio_model)
            guard = EgressGuard(
                pipeline=pipe,
                auditor=auditor,
                file_reader=lambda rel: file_map.get(rel, ""),
                ledger=sink,
                run_id=request_id,
            )
            budget_limits = BudgetConfig()
            router = TieredRouter(
                endpoints=endpoints,
                drivers=drivers,
                guard=guard,
                budget=BudgetTracker(budget_limits),
                store=sink,
                run_id=request_id,
            )
            task = ModelTask(
                role=role,  # type: ignore[arg-type]
                prompt=f"task_kind={task_kind} prompt_template_id={template_id}",
                payload_files=ordered_paths,
                min_tier=min_tier,
            )
            rehydrator = Rehydrator(vault)

            try:
                result = router.invoke(task, max_tier=max_tier)
                restored = rehydrator.text(result.text).text
                latency_ms = int(round(sink.receipts[-1].latency_ms)) if sink.receipts else 0
                return _response_envelope(
                    request_id=request_id,
                    status="ok",
                    served_tier=result.tier,
                    served_model=result.model or result.endpoint_id,
                    egress_audit=_build_egress_audit(sink, "pass_clean"),
                    rehydrated_output=restored,
                    latency_ms=latency_ms,
                    tokens_in=result.tokens_in,
                    tokens_out=result.tokens_out,
                )
            except EgressDenied as exc:
                msg = str(exc).lower()
                status = "denied_no_filter" if ("filter" in msg or "presidio" in msg) else "denied_by_sovereignty_tier"
                return _response_envelope(
                    request_id=request_id,
                    status=status,
                    served_tier=min_tier,
                    served_model="none",
                    egress_audit=_build_egress_audit(sink, status),
                )
            except AuditBlocked as exc:
                return _response_envelope(
                    request_id=request_id,
                    status="denied_by_sovereignty_tier",
                    served_tier=min_tier,
                    served_model="none",
                    egress_audit=_build_egress_audit(sink, f"blocked:{exc.category}:{exc.count}"),
                )
            except PolicySkip:
                return _response_envelope(
                    request_id=request_id,
                    status="tool_unavailable",
                    served_tier=min_tier,
                    served_model="none",
                    egress_audit=_build_egress_audit(sink, "tool_unavailable"),
                )
            except BudgetExceeded:
                return _response_envelope(
                    request_id=request_id,
                    status="budget_exhausted",
                    served_tier=min_tier,
                    served_model="none",
                    egress_audit=_build_egress_audit(sink, "budget_exhausted"),
                )
            except ModelGatewayError:
                return _response_envelope(
                    request_id=request_id,
                    status="error",
                    served_tier=min_tier,
                    served_model="none",
                    egress_audit=_build_egress_audit(sink, "gateway_error"),
                )
