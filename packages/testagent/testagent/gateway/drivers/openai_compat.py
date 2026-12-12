"""OpenAI-compatible HTTP JSON driver using stdlib urllib."""

from __future__ import annotations

import base64
import json
from pathlib import Path
import socket
from typing import Any
import urllib.error
import urllib.request

from testagent.contracts import ModelEndpoint, ModelGatewayError, ModelResult, ModelTask


def http_json_request(
    *,
    method: str,
    url: str,
    payload: dict[str, Any] | None,
    headers: dict[str, str],
    timeout_s: float,
    endpoint_id: str,
) -> dict[str, Any]:
    """Perform an HTTP JSON request with strict error classification (no silent retries)."""
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url=url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise ModelGatewayError(
                    f"Expected JSON object from endpoint '{endpoint_id}'",
                    endpoint_id=endpoint_id,
                    error_kind="invalid_response",
                    retryable=False,
                )
            return data
    except urllib.error.HTTPError as exc:
        code = int(exc.code)
        retryable = code >= 500 or code == 429
        kind = "rate_limit" if code == 429 else ("http_5xx" if code >= 500 else "http_4xx")
        raise ModelGatewayError(
            f"HTTP {code} from endpoint '{endpoint_id}'",
            endpoint_id=endpoint_id,
            error_kind=kind,
            retryable=retryable,
            status_code=code,
        ) from exc
    except (TimeoutError, socket.timeout) as exc:
        raise ModelGatewayError(
            f"Endpoint '{endpoint_id}' timed out after {timeout_s}s",
            endpoint_id=endpoint_id,
            error_kind="timeout",
            retryable=True,
        ) from exc
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, (TimeoutError, socket.timeout)):
            raise ModelGatewayError(
                f"Endpoint '{endpoint_id}' timed out after {timeout_s}s",
                endpoint_id=endpoint_id,
                error_kind="timeout",
                retryable=True,
            ) from exc
        raise ModelGatewayError(
            f"Endpoint '{endpoint_id}' unreachable: {type(exc).__name__}",
            endpoint_id=endpoint_id,
            error_kind="unreachable",
            retryable=True,
        ) from exc
    except OSError as exc:
        raise ModelGatewayError(
            f"Endpoint '{endpoint_id}' unreachable: {type(exc).__name__}",
            endpoint_id=endpoint_id,
            error_kind="unreachable",
            retryable=True,
        ) from exc
    except json.JSONDecodeError as exc:
        raise ModelGatewayError(
            f"Malformed JSON from endpoint '{endpoint_id}'",
            endpoint_id=endpoint_id,
            error_kind="invalid_json_response",
            retryable=False,
        ) from exc


class OpenAICompatDriver:
    """Driver for OpenAI-compatible `/chat/completions` endpoints."""

    driver_name = "openai_compat"

    def _chat_url(self, endpoint: ModelEndpoint) -> str:
        base = endpoint.base_url.rstrip("/")
        if not base:
            raise ModelGatewayError(
                f"Endpoint '{endpoint.id}' missing base_url",
                endpoint_id=endpoint.id,
                error_kind="missing_base_url",
                retryable=False,
            )
        return f"{base}/chat/completions"

    def invoke(
        self,
        endpoint: ModelEndpoint,
        task: ModelTask,
        api_key: str | None = None,
    ) -> ModelResult:
        url = self._chat_url(endpoint)
        messages: list[dict[str, Any]] = []
        if task.system:
            messages.append({"role": "system", "content": task.system})
        if task.payload_images:
            user_content: list[dict[str, Any]] = [{"type": "text", "text": task.prompt}]
            for raw_img in task.payload_images:
                img_path = Path(raw_img)
                if not img_path.is_file():
                    raise ModelGatewayError(
                        f"Missing image payload file: {img_path}",
                        endpoint_id=endpoint.id,
                        error_kind="invalid_image_payload",
                        retryable=False,
                    )
                suffix = img_path.suffix.lower()
                mime = (
                    "image/jpeg"
                    if suffix in (".jpg", ".jpeg")
                    else "image/webp"
                    if suffix == ".webp"
                    else "image/png"
                )
                b64 = base64.b64encode(img_path.read_bytes()).decode("ascii")
                user_content.append(
                    {
                        "type": "image_url",
                        "image_url": {"url": f"data:{mime};base64,{b64}"},
                    }
                )
            messages.append({"role": "user", "content": user_content})
        else:
            messages.append({"role": "user", "content": task.prompt})

        payload: dict[str, Any] = {
            "model": endpoint.model,
            "messages": messages,
            "temperature": 0.1,
        }
        if task.json_schema is not None:
            payload["response_format"] = {"type": "json_object"}

        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"

        data = http_json_request(
            method="POST",
            url=url,
            payload=payload,
            headers=headers,
            timeout_s=endpoint.timeout_s,
            endpoint_id=endpoint.id,
        )

        choices = data.get("choices")
        if not isinstance(choices, list) or not choices:
            raise ModelGatewayError(
                f"Missing choices in response from '{endpoint.id}'",
                endpoint_id=endpoint.id,
                error_kind="invalid_response",
                retryable=False,
            )
        msg = choices[0].get("message", {})
        text = str(msg.get("content", ""))
        usage = data.get("usage") or {}
        return ModelResult(
            text=text,
            endpoint_id=endpoint.id,
            tier=endpoint.tier,
            model=str(data.get("model") or endpoint.model),
            tokens_in=int(usage.get("prompt_tokens", 0) or 0),
            tokens_out=int(usage.get("completion_tokens", 0) or 0),
        )
