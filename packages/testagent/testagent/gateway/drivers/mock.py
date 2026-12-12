"""Mock replay and spy drivers for offline deterministic testing."""

from __future__ import annotations

import hashlib
from typing import Any

from testagent.contracts import ModelEndpoint, ModelGatewayError, ModelResult, ModelTask


def prompt_sha256_16(task: ModelTask) -> str:
    """Compute zero-content 16-hex prompt fingerprint matching receipt hashing."""
    material = f"{task.system or ''}\n---\n{task.prompt}"
    return hashlib.sha256(material.encode("utf-8", errors="replace")).hexdigest()[:16]


class MockDriver:
    """Deterministic replay driver keyed by (endpoint_id, prompt_sha256_16)."""

    driver_name = "mock"

    def __init__(self, responses: dict[tuple[str, str], str | Exception] | None = None) -> None:
        self.responses: dict[tuple[str, str], str | Exception] = dict(responses or {})
        self.calls: list[dict[str, Any]] = []

    def register(self, endpoint_id: str, prompt_hash: str, reply: str | Exception) -> None:
        self.responses[(endpoint_id, prompt_hash)] = reply

    def invoke(
        self,
        endpoint: ModelEndpoint,
        task: ModelTask,
        api_key: str | None = None,
    ) -> ModelResult:
        ph = prompt_sha256_16(task)
        self.calls.append({"endpoint_id": endpoint.id, "tier": endpoint.tier, "prompt_hash": ph, "task": task})
        key = (endpoint.id, ph)
        if key not in self.responses:
            raise ModelGatewayError(
                f"No mock replay entry for ({endpoint.id}, {ph})",
                endpoint_id=endpoint.id,
                error_kind="mock_miss",
                retryable=False,
            )
        entry = self.responses[key]
        if isinstance(entry, Exception):
            raise entry
        return ModelResult(
            text=entry,
            endpoint_id=endpoint.id,
            tier=endpoint.tier,
            model=endpoint.model or "mock",
            tokens_in=max(1, len(task.prompt) // 4),
            tokens_out=max(1, len(entry) // 4),
        )


class SpyDriver:
    """Test driver recording every outbound task payload and returning a fixed reply."""

    def __init__(
        self,
        *,
        driver_name: str = "mock",
        reply: str = '{"ok": true}',
        error: Exception | None = None,
    ) -> None:
        self.driver_name = driver_name
        self.reply = reply
        self.error = error
        self.calls: list[dict[str, Any]] = []

    def invoke(
        self,
        endpoint: ModelEndpoint,
        task: ModelTask,
        api_key: str | None = None,
    ) -> ModelResult:
        self.calls.append(
            {
                "endpoint_id": endpoint.id,
                "tier": endpoint.tier,
                "system": task.system,
                "prompt": task.prompt,
                "payload_files": list(task.payload_files),
            }
        )
        if self.error is not None:
            raise self.error
        return ModelResult(
            text=self.reply,
            endpoint_id=endpoint.id,
            tier=endpoint.tier,
            model=endpoint.model or "spy",
            tokens_in=max(1, len(task.prompt) // 4),
            tokens_out=max(1, len(self.reply) // 4),
        )
