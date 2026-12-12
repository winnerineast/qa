"""Tests for AgentCliDriver and `.git`-less audited ModelWorkspace."""

from __future__ import annotations

from pathlib import Path
import sys

import pytest

from testagent.contracts import (
    AuditBlocked,
    CommandsConfig,
    FilesConfig,
    ModelEndpoint,
    ModelGatewayError,
    ModelTask,
    TargetProfile,
    Tier,
)
from testagent.gateway.drivers.agent_cli import AgentCliDriver, build_cli_command
from testagent.privacy import EgressAuditor, FilterPipeline, PermissionMatrix, TokenVault
from testagent.sandbox import ModelWorkspace, gc_sandboxes


def test_build_cli_commands(tmp_path: Path) -> None:
    assert build_cli_command("claude", tmp_path) == ["claude", "-p", "--tools", "", "--output-format", "json"]
    assert build_cli_command("claude", tmp_path, allow_read_tools=True) == [
        "claude",
        "-p",
        "--tools",
        "Read,Glob,Grep",
        "--output-format",
        "json",
    ]
    assert build_cli_command("codex", tmp_path) == [
        "codex",
        "exec",
        "--skip-git-repo-check",
        "--ephemeral",
        "--json",
        "-C",
        str(tmp_path),
        "-",
    ]
    assert build_cli_command("agy", tmp_path, prompt_text="hello") == [
        "agy",
        "--disable-slash-commands",
        "--output-format",
        "json",
        "-p",
        "hello",
    ]


def test_agent_cli_driver_invoke_and_git_guard(tmp_path: Path) -> None:
    work = tmp_path / "clean_ws"
    work.mkdir()

    fake_script = tmp_path / "fake_cli.py"
    fake_script.write_text(
        "import sys; data = sys.stdin.read(); sys.stdout.write('ECHO:' + data.splitlines()[-1])\n",
        encoding="utf-8",
    )

    ep = ModelEndpoint(
        id="codex-cli",
        tier=Tier.T3_PUBLIC,
        driver="agent_cli",
        cli="codex",
        roles=["review"],
        family="openai",
        enabled=True,
    )
    driver = AgentCliDriver(workspace_dir=work, cli_overrides={"codex": [sys.executable, str(fake_script)]})
    res = driver.invoke(ep, ModelTask(role="review", system="SYS", prompt="hello_world"))
    assert res.text == "ECHO:hello_world"
    assert res.endpoint_id == "codex-cli"

    # Must refuse to execute inside a directory containing .git.
    (work / ".git").mkdir()
    with pytest.raises(ModelGatewayError) as exc_info:
        driver.invoke(ep, ModelTask(role="review", prompt="hello_world"))
    assert exc_info.value.error_kind == "unsafe_workspace"


def test_agent_cli_driver_agy_prompt_flag_and_large_prompt_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import json
    import testagent.gateway.drivers.agent_cli as mod

    work = tmp_path / "agy_ws"
    work.mkdir()
    captured: list[dict[str, object]] = []
    next_stdout = [
        json.dumps(
            {
                "status": "SUCCESS",
                "response": '{"ok": true}',
                "usage": {"input_tokens": 123, "output_tokens": 45},
            }
        ).encode("utf-8"),
        json.dumps(
            {
                "status": "SUCCESS",
                "response": '{"ok": true}',
                "usage": {"input_tokens": 300, "output_tokens": 12},
            }
        ).encode("utf-8"),
        json.dumps(
            {
                "status": "SUCCESS",
                "response": "",
                "denied_actions": [{"action": "mcp"}],
            }
        ).encode("utf-8"),
    ]

    class _FakeProc:
        def __init__(self, cmd: list[str], cwd: str) -> None:
            self.pid = 999
            self.returncode = 0
            self._cmd = cmd
            self._cwd = Path(cwd)

        def communicate(self, input: bytes | None = None, timeout: float | None = None) -> tuple[bytes, bytes]:
            pf = self._cwd / "_testagent_prompt.txt"
            captured.append(
                {
                    "cmd": list(self._cmd),
                    "stdin": input,
                    "prompt_file_exists": pf.exists(),
                    "prompt_file_len": len(pf.read_text(encoding="utf-8")) if pf.exists() else 0,
                }
            )
            return next_stdout.pop(0), b""

    def _fake_popen(cmd, cwd=None, stdin=None, stdout=None, stderr=None):  # noqa: ANN001
        return _FakeProc(list(cmd), str(cwd))

    monkeypatch.setattr(mod.subprocess, "Popen", _fake_popen)
    ep = ModelEndpoint(
        id="agy-cli",
        tier=Tier.T3_PUBLIC,
        driver="agent_cli",
        cli="agy",
        roles=["review"],
        family="google",
        enabled=True,
    )

    driver_no_ws = AgentCliDriver(workspace_dir=None)
    res_small = driver_no_ws.invoke(ep, ModelTask(role="review", system="SYS", prompt="short_prompt"))
    assert res_small.text == '{"ok": true}'
    assert res_small.tokens_in == 123
    assert res_small.tokens_out == 45
    assert captured[0]["cmd"][:5] == [
        "agy",
        "--disable-slash-commands",
        "--output-format",
        "json",
        "-p",
    ]
    assert "Do not invoke any tools" in str(captured[0]["cmd"][5])
    assert str(captured[0]["cmd"][5]).endswith("SYS\n\nshort_prompt")
    assert captured[0]["stdin"] == b""
    assert captured[0]["prompt_file_exists"] is False

    driver = AgentCliDriver(workspace_dir=work)
    big_prompt = "A" * 28500
    res_big = driver.invoke(ep, ModelTask(role="review", prompt=big_prompt))
    assert res_big.text == '{"ok": true}'
    assert res_big.tokens_in == 300
    assert res_big.tokens_out == 12
    assert captured[1]["prompt_file_exists"] is True
    assert captured[1]["prompt_file_len"] == 28500
    assert "_testagent_prompt.txt" in str(captured[1]["cmd"][-1])
    assert not (work / "_testagent_prompt.txt").exists()

    with pytest.raises(ModelGatewayError) as exc_empty:
        driver_no_ws.invoke(ep, ModelTask(role="review", prompt="short_prompt"))
    assert exc_empty.value.error_kind == "cli_empty_response"


def test_agent_cli_driver_parses_claude_and_codex_json_usage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import json
    import testagent.gateway.drivers.agent_cli as mod

    work = tmp_path / "cli_json_ws"
    work.mkdir()
    replies: list[bytes] = [
        json.dumps(
            {
                "type": "result",
                "is_error": False,
                "result": '{"test_code": "pass"}',
                "usage": {
                    "input_tokens": 100,
                    "cache_creation_input_tokens": 50,
                    "cache_read_input_tokens": 25,
                    "output_tokens": 30,
                },
            }
        ).encode("utf-8"),
        "\n".join(
            [
                json.dumps({"type": "thread.started", "thread_id": "t1"}),
                json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": '{"ok": true}'}}),
                json.dumps({"type": "turn.completed", "usage": {"input_tokens": 500, "output_tokens": 12}}),
            ]
        ).encode("utf-8"),
        json.dumps({"type": "thread.started", "thread_id": "t2"}).encode("utf-8"),
    ]

    class _FakeProc:
        def __init__(self) -> None:
            self.pid = 777
            self.returncode = 0

        def communicate(self, input: bytes | None = None, timeout: float | None = None) -> tuple[bytes, bytes]:
            return replies.pop(0), b""

    monkeypatch.setattr(mod.subprocess, "Popen", lambda *a, **kw: _FakeProc())
    driver = AgentCliDriver(workspace_dir=work)

    ep_claude = ModelEndpoint(
        id="claude-cli",
        tier=Tier.T2_ENTERPRISE,
        driver="agent_cli",
        cli="claude",
        roles=["author"],
        family="anthropic",
        enabled=True,
    )
    res_c = driver.invoke(ep_claude, ModelTask(role="author", prompt="write test"))
    assert res_c.text == '{"test_code": "pass"}'
    assert res_c.tokens_in == 175
    assert res_c.tokens_out == 30

    ep_codex = ModelEndpoint(
        id="codex-cli",
        tier=Tier.T3_PUBLIC,
        driver="agent_cli",
        cli="codex",
        roles=["review"],
        family="openai",
        enabled=True,
    )
    res_x = driver.invoke(ep_codex, ModelTask(role="review", prompt="check code"))
    assert res_x.text == '{"ok": true}'
    assert res_x.tokens_in == 500
    assert res_x.tokens_out == 12

    with pytest.raises(ModelGatewayError) as exc_codex_empty:
        driver.invoke(ep_codex, ModelTask(role="review", prompt="check code"))
    assert exc_codex_empty.value.error_kind == "cli_empty_response"


def test_model_workspace_filters_denies_secrets_and_audits(tmp_path: Path) -> None:
    matrix = PermissionMatrix.load()
    auditor = EgressAuditor(matrix=matrix)
    prof = TargetProfile(
        name="ws_test",
        repo=str(tmp_path),
        commands=CommandsConfig(full_suite=["pytest"], targeted=["pytest"]),
        files=FilesConfig(secret_file=["**/*.key"], public_oss=["vendor/**"]),
    )
    with TokenVault("ws_test", db_path=tmp_path / "vault.db") as vault:
        pipe = FilterPipeline(matrix=matrix, vault=vault, profile=prof, project_symbols={"compute_score"})
        files = {
            "pkg/mod.py": "def compute_score(x):\n    return x + 1\n",
            "secrets/app.key": "PRIVATE_KEY=supersecret",
        }
        ws = ModelWorkspace(
            files=files,
            pipeline=pipe,
            auditor=auditor,
            tier=Tier.T3_PUBLIC,
            endpoint_id="codex-cli",
        )
        with ws as ws_dir:
            assert not (ws_dir / ".git").exists()
            assert ws.files_sent == 1
            assert ws.files_denied == 1
            assert ws.denied_paths == ["secrets/app.key"]
            redacted_py = list(ws_dir.rglob("*.py"))
            assert len(redacted_py) == 1
            text = redacted_py[0].read_text(encoding="utf-8")
            assert "compute_score" not in text
            assert "def " in text
            assert not list(ws_dir.rglob("*.key"))

        assert not ws_dir.exists()

        # Verify fail-closed AuditBlocked cleans up workspace when auditor detects unmasked term.
        bad_auditor = EgressAuditor(matrix=matrix, wordlist_terms=["forbiddenclient"])
        bad_ws = ModelWorkspace(
            files={"vendor/notes.txt": "mention forbiddenclient here"},
            pipeline=pipe,
            auditor=bad_auditor,
            tier=Tier.T3_PUBLIC,
        )
        with pytest.raises(AuditBlocked):
            with bad_ws:
                pass
        assert not bad_ws.dir.exists()
        assert gc_sandboxes() >= 0
