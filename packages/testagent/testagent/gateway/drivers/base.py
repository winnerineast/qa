"""Base driver protocol and credential resolution."""

from __future__ import annotations

import os
from typing import Protocol

import keyring

from testagent.contracts import ModelEndpoint, ModelGatewayError, ModelResult, ModelTask


class Driver(Protocol):
    """Protocol implemented by all model endpoint drivers."""

    driver_name: str

    def invoke(
        self,
        endpoint: ModelEndpoint,
        task: ModelTask,
        api_key: str | None = None,
    ) -> ModelResult:
        """Execute a model task on the configured endpoint."""
        ...


def resolve_api_key(api_key_ref: str | None, endpoint_id: str) -> str | None:
    """Resolve an API key from env or OS keyring without logging its value."""
    if not api_key_ref:
        return None
    if api_key_ref.startswith("env:"):
        var_name = api_key_ref[4:].strip()
        val = os.environ.get(var_name, "").strip()
        if not val:
            raise ModelGatewayError(
                f"Missing environment variable '{var_name}' for endpoint '{endpoint_id}'",
                endpoint_id=endpoint_id,
                error_kind="missing_api_key",
                retryable=False,
            )
        return val
    if api_key_ref.startswith("keyring:"):
        spec = api_key_ref[8:]
        service, _, user = spec.partition("/")
        val = keyring.get_password(service, user)
        if not val:
            raise ModelGatewayError(
                f"Missing keyring entry for endpoint '{endpoint_id}'",
                endpoint_id=endpoint_id,
                error_kind="missing_api_key",
                retryable=False,
            )
        return val
    raise ModelGatewayError(
        f"Unsupported api_key_ref format for endpoint '{endpoint_id}'",
        endpoint_id=endpoint_id,
        error_kind="invalid_api_key_ref",
        retryable=False,
    )
