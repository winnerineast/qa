"""Ollama HTTP driver with `/api/tags` build-digest verification."""

from __future__ import annotations

from testagent.contracts import ModelEndpoint, ModelGatewayError, ModelResult, ModelTask
from testagent.gateway.drivers.openai_compat import OpenAICompatDriver, http_json_request


def list_tags(base_url: str, *, timeout_s: float = 5.0, endpoint_id: str = "ollama") -> dict[str, str]:
    """Fetch `{model_name: digest}` from Ollama `/api/tags`."""
    root = base_url.rstrip("/")
    if root.endswith("/v1"):
        root = root[:-3]
    url = f"{root}/api/tags"
    data = http_json_request(
        method="GET",
        url=url,
        payload=None,
        headers={},
        timeout_s=timeout_s,
        endpoint_id=endpoint_id,
    )
    models = data.get("models")
    if not isinstance(models, list):
        raise ModelGatewayError(
            f"Invalid /api/tags payload from '{endpoint_id}'",
            endpoint_id=endpoint_id,
            error_kind="invalid_response",
            retryable=False,
        )
    out: dict[str, str] = {}
    for entry in models:
        if isinstance(entry, dict) and entry.get("name"):
            out[str(entry["name"])] = str(entry.get("digest") or "")
    return out


class OllamaDriver(OpenAICompatDriver):
    """Driver for local or trusted-host Ollama instances."""

    driver_name = "ollama"

    def _chat_url(self, endpoint: ModelEndpoint) -> str:
        base = endpoint.base_url.rstrip("/")
        if not base:
            raise ModelGatewayError(
                f"Endpoint '{endpoint.id}' missing base_url",
                endpoint_id=endpoint.id,
                error_kind="missing_base_url",
                retryable=False,
            )
        if not base.endswith("/v1"):
            base = f"{base}/v1"
        return f"{base}/chat/completions"

    def invoke(
        self,
        endpoint: ModelEndpoint,
        task: ModelTask,
        api_key: str | None = None,
    ) -> ModelResult:
        if endpoint.digest:
            tags = list_tags(endpoint.base_url, timeout_s=min(endpoint.timeout_s, 10.0), endpoint_id=endpoint.id)
            actual = tags.get(endpoint.model)
            if actual is None or actual != endpoint.digest:
                raise ModelGatewayError(
                    f"Model digest mismatch for '{endpoint.model}' on '{endpoint.id}'",
                    endpoint_id=endpoint.id,
                    error_kind="digest_mismatch",
                    retryable=False,
                )
        return super().invoke(endpoint, task, api_key=api_key)
