"""Tests for model gateway drivers (offline, mocked HTTP)."""

from __future__ import annotations

import io
import json
import urllib.error

import pytest

from testagent.contracts import ModelEndpoint, ModelGatewayError, ModelTask, Tier
from testagent.gateway.drivers import (
    AgentCliDriver,
    GhModelsDriver,
    MockDriver,
    OllamaDriver,
    OpenAICompatDriver,
    prompt_sha256_16,
    resolve_api_key,
)


def test_resolve_api_key_env_and_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TEST_KEY_X", "secret-val")
    assert resolve_api_key("env:TEST_KEY_X", "ep1") == "secret-val"
    monkeypatch.delenv("TEST_KEY_X")
    with pytest.raises(ModelGatewayError) as exc_info:
        resolve_api_key("env:TEST_KEY_X", "ep1")
    assert exc_info.value.error_kind == "missing_api_key"
    assert exc_info.value.retryable is False


def test_placeholder_drivers_fail_explicitly() -> None:
    ep_gh = ModelEndpoint(id="gh", tier=Tier.T3_PUBLIC, driver="gh_models", roles=["review"], family="github")
    ep_cli = ModelEndpoint(
        id="cli", tier=Tier.T3_PUBLIC, driver="agent_cli", cli="codex", roles=["explore"], family="openai"
    )
    task = ModelTask(role="review", prompt="hi")
    with pytest.raises(ModelGatewayError) as e1:
        GhModelsDriver().invoke(ep_gh, task)
    assert e1.value.error_kind == "not_implemented"
    driver = AgentCliDriver(cli_overrides={"codex": ["nonexistent-codex-bin-xyz"]})
    with pytest.raises(ModelGatewayError) as e2:
        driver.invoke(ep_cli, task)
    assert e2.value.error_kind == "cli_unavailable"


def test_ollama_digest_mismatch_is_non_retryable(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_urlopen(req, timeout=10.0):
        payload = json.dumps({"models": [{"name": "gemma4:e4b", "digest": "sha256:actual"}]}).encode("utf-8")
        return io.BytesIO(payload)

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    ep = ModelEndpoint(
        id="t1",
        tier=Tier.T1_TRUSTED_HOST,
        driver="ollama",
        model="gemma4:e4b",
        base_url="https://trusted.example.com",
        digest="sha256:expected",
        roles=["review"],
        family="trusted",
    )
    with pytest.raises(ModelGatewayError) as exc_info:
        OllamaDriver().invoke(ep, ModelTask(role="review", prompt="ping"))
    assert exc_info.value.error_kind == "digest_mismatch"
    assert exc_info.value.retryable is False


def test_openai_compat_http_error_retryable_classification(monkeypatch: pytest.MonkeyPatch) -> None:
    ep = ModelEndpoint(
        id="ica",
        tier=Tier.T2_ENTERPRISE,
        driver="openai_compat",
        model="m",
        base_url="https://ica.example.com/v1",
        roles=["review"],
        family="ica",
    )
    task = ModelTask(role="review", prompt="hello")

    def raise_401(req, timeout=10.0):
        raise urllib.error.HTTPError(req.full_url, 401, "Unauthorized", {}, None)

    monkeypatch.setattr("urllib.request.urlopen", raise_401)
    with pytest.raises(ModelGatewayError) as e401:
        OpenAICompatDriver().invoke(ep, task)
    assert e401.value.retryable is False
    assert e401.value.error_kind == "http_4xx"

    def raise_503(req, timeout=10.0):
        raise urllib.error.HTTPError(req.full_url, 503, "Unavailable", {}, None)

    monkeypatch.setattr("urllib.request.urlopen", raise_503)
    with pytest.raises(ModelGatewayError) as e503:
        OpenAICompatDriver().invoke(ep, task)
    assert e503.value.retryable is True
    assert e503.value.error_kind == "http_5xx"


def test_mock_driver_replay() -> None:
    task = ModelTask(role="review", prompt="check")
    ep = ModelEndpoint(id="m1", tier=Tier.T0_LOCAL, driver="mock", roles=["review"], family="mock")
    drv = MockDriver({("m1", prompt_sha256_16(task)): '{"ok": true}'})
    res = drv.invoke(ep, task)
    assert res.text == '{"ok": true}'


def test_openai_compat_timeout_and_json_schema(monkeypatch: pytest.MonkeyPatch) -> None:
    ep = ModelEndpoint(
        id="ica",
        tier=Tier.T2_ENTERPRISE,
        driver="openai_compat",
        model="m",
        base_url="https://ica.example.com/v1",
        timeout_s=15.0,
        roles=["review"],
        family="ica",
    )

    def raise_timeout(req, timeout=10.0):
        raise TimeoutError("timed out")

    monkeypatch.setattr("urllib.request.urlopen", raise_timeout)
    with pytest.raises(ModelGatewayError) as exc_to:
        OpenAICompatDriver().invoke(ep, ModelTask(role="review", prompt="hello"))
    assert exc_to.value.error_kind == "timeout"
    assert exc_to.value.retryable is True

    captured_body: dict[str, object] = {}

    class _FakeResp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def capture_ok(req, timeout=10.0):
        captured_body.update(json.loads(req.data.decode("utf-8")))
        return _FakeResp(json.dumps({"choices": [{"message": {"content": '{"ok": true}'}}]}).encode("utf-8"))

    monkeypatch.setattr("urllib.request.urlopen", capture_ok)
    OpenAICompatDriver().invoke(ep, ModelTask(role="review", prompt="hi", json_schema={"type": "object"}))
    assert captured_body.get("response_format") == {"type": "json_object"}
