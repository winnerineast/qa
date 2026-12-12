"""Offline unit tests for gateway-ask.v1 local privacy proxy."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from testagent import cli
from testagent.contracts import ModelEndpoint, Tier
from testagent.gateway.ask_bridge import GATEWAY_SCHEMA_VERSION, handle_gateway_ask
from testagent.gateway.drivers.mock import SpyDriver


def _sample_request(*, secret: str = "ghp_1234567890abcdef1234567890abcdef1234") -> dict:
    return {
        "schema_version": GATEWAY_SCHEMA_VERSION,
        "request_id": "gw-unit-01",
        "role": "review",
        "min_tier": "T0_LOCAL",
        "max_tier": "T2_ENTERPRISE",
        "task_kind": "interrogate_diff_claim",
        "context_files": [
            {
                "path": "pkg/auth.py",
                "snippet": f"TOKEN = '{secret}'\ndef verify(user):\n    return user\n",
            }
        ],
        "prompt_template_id": "diff.interrogate.v1",
        "budget": {"max_tokens": 1024, "timeout_sec": 30},
    }


def test_gateway_ask_redacts_secret_and_returns_ok() -> None:
    secret = "ghp_1234567890abcdef1234567890abcdef1234"
    spy = SpyDriver(driver_name="mock", reply='{"candidates": []}')
    ep = ModelEndpoint(
        id="gw-mock-t2",
        tier=Tier.T2_ENTERPRISE,
        driver="mock",
        model="mock-sonnet",
        roles=["review"],
        family="mock",
    )

    resp = handle_gateway_ask(
        _sample_request(secret=secret),
        endpoints_override=[ep],
        drivers_override={"mock": spy},
    )

    assert resp["schema_version"] == GATEWAY_SCHEMA_VERSION
    assert resp["request_id"] == "gw-unit-01"
    assert resp["status"] == "ok"
    assert resp["served_tier"] == "T2_ENTERPRISE"
    assert resp["served_model"] == "mock-sonnet"
    assert resp["egress_audit"]["files_sent"] == 1
    assert resp["egress_audit"]["files_denied"] == 0
    assert resp["egress_audit"]["audit_result"] == "ok"
    assert resp["egress_audit"]["redacted_counts"].get("secret", 0) >= 1
    assert resp["rehydrated_output"] == '{"candidates": []}'
    assert len(spy.calls) == 1
    assert secret not in spy.calls[0]["prompt"]


def test_gateway_ask_rejects_unknown_schema_version_fail_closed() -> None:
    bad = _sample_request()
    bad["schema_version"] = "gateway-ask.v99"
    with pytest.raises(ValueError, match="Unsupported gateway-ask schema_version"):
        handle_gateway_ask(bad)


def test_gateway_ask_returns_tool_unavailable_when_no_endpoints() -> None:
    resp = handle_gateway_ask(_sample_request(), endpoints_override=[], drivers_override={})
    assert resp["status"] == "tool_unavailable"
    assert "rehydrated_output" not in resp


def test_cli_gateway_ask_roundtrip_and_invalid_exit_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    in_file = tmp_path / "req.json"
    out_file = tmp_path / "resp.json"
    in_file.write_text(json.dumps(_sample_request()), encoding="utf-8")

    monkeypatch.setenv("TESTAGENT_GATEWAY_MOCK_RESPONSE", '{"candidates": []}')
    rc = cli.main(["gateway", "ask", "--in", str(in_file), "--out", str(out_file)])
    assert rc == 0
    payload = json.loads(out_file.read_text(encoding="utf-8"))
    assert payload["status"] == "ok"
    assert payload["rehydrated_output"] == '{"candidates": []}'

    bad_file = tmp_path / "bad.json"
    bad_file.write_text('{"schema_version": "gateway-ask.v99"}', encoding="utf-8")
    rc_bad = cli.main(["gateway", "ask", "--in", str(bad_file)])
    assert rc_bad == 2
