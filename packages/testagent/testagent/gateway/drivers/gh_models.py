"""Placeholder driver for GitHub Models (explicitly not implemented)."""

from __future__ import annotations

from testagent.contracts import ModelEndpoint, ModelGatewayError, ModelResult, ModelTask


class GhModelsDriver:
    """Disabled placeholder for GitHub Models."""

    driver_name = "gh_models"

    def invoke(
        self,
        endpoint: ModelEndpoint,
        task: ModelTask,
        api_key: str | None = None,
    ) -> ModelResult:
        raise ModelGatewayError(
            f"gh_models driver is a placeholder and not implemented (endpoint '{endpoint.id}')",
            endpoint_id=endpoint.id,
            error_kind="not_implemented",
            retryable=False,
        )
