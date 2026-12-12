"""Adapters: how an arm is called (DESIGN.md section 51, D-5).

Only the ``command`` adapter exists in Phase 1. It sends one JSON request per
line on stdin and reads one JSON response per line on stdout. Requests carry
only ``case_id`` and ``query``. Gold labels and any other dataset columns never
reach the adapter.

Failure is explicit: a non-zero exit raises ``AdapterError`` with the exit code
only. Stderr is not echoed, because it can contain prompt or input text.
"""

from __future__ import annotations

import json
import os
import subprocess
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class AdapterError(RuntimeError):
    """Raised when an arm cannot answer a request set."""


_NUMERIC_NONNEG_FLOAT_FIELDS = frozenset({"latency_ms"})
_NUMERIC_NONNEG_INT_FIELDS = frozenset(
    {"prompt_tokens", "completion_tokens", "tool_rounds", "tool_errors", "tool_recovered"}
)
_BOOL_FIELDS = frozenset({"cache_hit"})


def parse_telemetry(raw: Any) -> dict[str, Any]:
    """Validate and extract whitelisted per-case adapter telemetry without leaking raw text."""
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise AdapterError("command adapter telemetry must be a JSON object when present")
    cleaned: dict[str, Any] = {}
    for key in _NUMERIC_NONNEG_FLOAT_FIELDS:
        if key in raw and raw[key] is not None:
            val = raw[key]
            if isinstance(val, bool) or not isinstance(val, (int, float)) or val < 0:
                raise AdapterError(f"telemetry.{key} must be a non-negative number")
            cleaned[key] = float(val)
    for key in _NUMERIC_NONNEG_INT_FIELDS:
        if key in raw and raw[key] is not None:
            val = raw[key]
            if isinstance(val, bool) or not isinstance(val, int) or val < 0:
                raise AdapterError(f"telemetry.{key} must be a non-negative integer")
            cleaned[key] = int(val)
    for key in _BOOL_FIELDS:
        if key in raw and raw[key] is not None:
            val = raw[key]
            if not isinstance(val, bool):
                raise AdapterError(f"telemetry.{key} must be a boolean")
            cleaned[key] = val
    return cleaned


@dataclass(frozen=True)
class BatchResult:
    responses: dict[str, dict[str, Any]]  # case id -> the adapter's full response object
    elapsed_ms: float


def run_command_adapter(
    command: Sequence[str],
    root: Path,
    requests: Sequence[Mapping[str, Any]],
    *,
    timeout_sec: float | None = None,
    env: Mapping[str, str] | None = None,
) -> BatchResult:
    """Run one batch of requests through a command arm, with the target as working directory."""
    payload = "".join(json.dumps(dict(req), sort_keys=True) + "\n" for req in requests)
    run_env = {**os.environ, **{str(k): str(v) for k, v in env.items()}} if env else None
    started = time.perf_counter()
    try:
        completed = subprocess.run(
            list(command),
            input=payload,
            capture_output=True,
            text=True,
            cwd=root,
            env=run_env,
            timeout=timeout_sec,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise AdapterError(f"command adapter timed out after {timeout_sec}s") from exc
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    if completed.returncode != 0:
        raise AdapterError(f"command adapter exited with status {completed.returncode}")

    responses: dict[str, dict[str, Any]] = {}
    for line in completed.stdout.splitlines():
        if not line.strip():
            continue
        response = json.loads(line)
        if not isinstance(response, dict) or "case_id" not in response:
            raise AdapterError("command adapter returned a response without a case_id")
        if "telemetry" in response:
            response["telemetry"] = parse_telemetry(response.get("telemetry"))
        responses[str(response["case_id"])] = response

    expected = {str(req["case_id"]) for req in requests}
    missing = sorted(expected - set(responses))
    if missing:
        raise AdapterError(f"command adapter returned no response for {len(missing)} request(s)")
    return BatchResult(responses=responses, elapsed_ms=elapsed_ms)
