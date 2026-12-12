"""Zero-content invocation receipt builder."""

from __future__ import annotations

import hashlib
import uuid

from testagent.contracts import ModelEndpoint, ModelResult, ModelTask, Receipt


def hash_prompt_16(task: ModelTask) -> str:
    """Compute a 16-hex SHA-256 fingerprint of a task's system and prompt text."""
    material = f"{task.system or ''}\n---\n{task.prompt}"
    return hashlib.sha256(material.encode("utf-8", errors="replace")).hexdigest()[:16]


def build_receipt(
    *,
    run_id: str,
    endpoint: ModelEndpoint,
    task: ModelTask,
    latency_ms: float,
    result: ModelResult | None = None,
    ok: bool = True,
    error_kind: str = "",
    matrix_hash: str = "",
) -> Receipt:
    """Build a zero-content Receipt for one endpoint attempt."""
    return Receipt(
        receipt_id=f"rcpt_{uuid.uuid4().hex[:12]}",
        run_id=run_id,
        endpoint_id=endpoint.id,
        tier=endpoint.tier,
        model=(result.model if result and result.model else endpoint.model),
        driver=endpoint.driver,
        role=task.role,
        prompt_sha256_16=hash_prompt_16(task),
        latency_ms=round(latency_ms, 3),
        tokens_in=(result.tokens_in if result else 0),
        tokens_out=(result.tokens_out if result else 0),
        ok=ok,
        error_kind=error_kind,
        matrix_hash=matrix_hash,
    )
