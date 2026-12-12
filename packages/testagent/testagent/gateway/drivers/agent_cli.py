"""Headless agent CLI driver (`claude`, `codex`, `agy`) running in `.git`-less workspaces."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import sys
import uuid

from testagent.contracts import CliKind, ModelEndpoint, ModelGatewayError, ModelResult, ModelTask
from testagent.paths import get_testagent_home


def _kill_process_tree(proc: subprocess.Popen[bytes]) -> None:
    if sys.platform == "win32":
        subprocess.run(
            ["taskkill", "/T", "/F", "/PID", str(proc.pid)],
            capture_output=True,
            check=False,
        )
    else:
        proc.kill()


def _rmtree_quiet(path: Path) -> None:
    if path.exists():
        shutil.rmtree(path, ignore_errors=True)


def build_cli_command(
    cli: CliKind,
    work_dir: Path,
    *,
    prompt_text: str | None = None,
    allow_read_tools: bool = False,
) -> list[str]:
    """Construct headless non-interactive argv for `claude`, `codex`, or `agy`."""
    if cli == "claude":
        tools = "Read,Glob,Grep" if allow_read_tools else ""
        return ["claude", "-p", "--tools", tools, "--output-format", "json"]
    if cli == "codex":
        return ["codex", "exec", "--skip-git-repo-check", "--ephemeral", "--json", "-C", str(work_dir), "-"]
    if cli == "agy":
        return ["agy", "--disable-slash-commands", "--output-format", "json", "-p", prompt_text or ""]
    raise ValueError(f"Unsupported CLI kind: {cli!r}")


def _parse_cli_json_output(cli: CliKind, out_text: str, endpoint_id: str) -> tuple[str, int, int]:
    """Parse structured JSON/JSONL CLI output into `(text, tokens_in, tokens_out)`."""
    if cli == "agy":
        try:
            env = json.loads(out_text)
        except ValueError as exc:
            raise ModelGatewayError(
                f"agent_cli returned invalid JSON envelope for '{endpoint_id}'",
                endpoint_id=endpoint_id,
                error_kind="cli_invalid_json",
                retryable=True,
            ) from exc
        if not isinstance(env, dict):
            raise ModelGatewayError(
                f"agent_cli returned non-object JSON envelope for '{endpoint_id}'",
                endpoint_id=endpoint_id,
                error_kind="cli_invalid_json",
                retryable=True,
            )
        response = str(env.get("response") or "")
        usage = env.get("usage") if isinstance(env.get("usage"), dict) else {}
        tokens_in = int(usage.get("input_tokens") or 0)
        tokens_out = int(usage.get("output_tokens") or 0)
        if not response.strip():
            raise ModelGatewayError(
                f"agent_cli returned empty response for '{endpoint_id}'",
                endpoint_id=endpoint_id,
                error_kind="cli_empty_response",
                retryable=True,
            )
        return response, tokens_in, tokens_out

    if cli == "claude":
        try:
            env = json.loads(out_text)
        except ValueError as exc:
            raise ModelGatewayError(
                f"agent_cli returned invalid JSON envelope for '{endpoint_id}'",
                endpoint_id=endpoint_id,
                error_kind="cli_invalid_json",
                retryable=True,
            ) from exc
        if not isinstance(env, dict):
            raise ModelGatewayError(
                f"agent_cli returned non-object JSON envelope for '{endpoint_id}'",
                endpoint_id=endpoint_id,
                error_kind="cli_invalid_json",
                retryable=True,
            )
        if env.get("is_error"):
            raise ModelGatewayError(
                f"agent_cli reported error result for '{endpoint_id}'",
                endpoint_id=endpoint_id,
                error_kind="cli_error",
                retryable=True,
            )
        result = str(env.get("result") or "")
        usage = env.get("usage") if isinstance(env.get("usage"), dict) else {}
        tokens_in = (
            int(usage.get("input_tokens") or 0)
            + int(usage.get("cache_creation_input_tokens") or 0)
            + int(usage.get("cache_read_input_tokens") or 0)
        )
        tokens_out = int(usage.get("output_tokens") or 0)
        if not result.strip():
            raise ModelGatewayError(
                f"agent_cli returned empty response for '{endpoint_id}'",
                endpoint_id=endpoint_id,
                error_kind="cli_empty_response",
                retryable=True,
            )
        return result, tokens_in, tokens_out

    if cli == "codex":
        messages: list[str] = []
        tokens_in = 0
        tokens_out = 0
        events_seen = 0
        for raw_ln in out_text.splitlines():
            ln = raw_ln.strip()
            if not ln:
                continue
            try:
                ev = json.loads(ln)
            except ValueError:
                continue
            if not isinstance(ev, dict):
                continue
            events_seen += 1
            ev_type = ev.get("type")
            if ev_type == "item.completed":
                item = ev.get("item")
                if isinstance(item, dict) and item.get("type") == "agent_message":
                    msg_txt = str(item.get("text") or "")
                    if msg_txt:
                        messages.append(msg_txt)
            elif ev_type == "turn.completed":
                usage = ev.get("usage") if isinstance(ev.get("usage"), dict) else {}
                tokens_in += int(usage.get("input_tokens") or 0)
                tokens_out += int(usage.get("output_tokens") or 0)
        if events_seen == 0:
            raise ModelGatewayError(
                f"agent_cli returned invalid JSONL stream for '{endpoint_id}'",
                endpoint_id=endpoint_id,
                error_kind="cli_invalid_json",
                retryable=True,
            )
        combined = "\n".join(messages).strip()
        if not combined:
            raise ModelGatewayError(
                f"agent_cli returned empty response for '{endpoint_id}'",
                endpoint_id=endpoint_id,
                error_kind="cli_empty_response",
                retryable=True,
            )
        return combined, tokens_in, tokens_out

    raise ValueError(f"Unsupported CLI kind: {cli!r}")


class AgentCliDriver:
    """Subprocess driver for claude/codex/agy running strictly outside `.git` repositories."""

    driver_name = "agent_cli"

    def __init__(
        self,
        *,
        workspace_dir: Path | None = None,
        cli_overrides: dict[str, list[str]] | None = None,
    ) -> None:
        self.workspace_dir = workspace_dir
        self.cli_overrides = dict(cli_overrides or {})

    def _build_stdin(self, task: ModelTask) -> str:
        if task.system:
            return f"{task.system.strip()}\n\n{task.prompt}"
        return task.prompt

    def invoke(
        self,
        endpoint: ModelEndpoint,
        task: ModelTask,
        api_key: str | None = None,
    ) -> ModelResult:
        if endpoint.cli is None:
            raise ModelGatewayError(
                f"Endpoint '{endpoint.id}' missing cli kind",
                endpoint_id=endpoint.id,
                error_kind="invalid_endpoint",
                retryable=False,
            )

        temp_created = False
        work_dir = self.workspace_dir
        if work_dir is None:
            work_dir = get_testagent_home() / "mw" / f"cli_{uuid.uuid4().hex[:8]}"
            work_dir.mkdir(parents=True, exist_ok=True)
            temp_created = True

        prompt_file: Path | None = None
        try:
            if (work_dir / ".git").exists():
                raise ModelGatewayError(
                    f"Refusing to run agent_cli inside a git repository for '{endpoint.id}'",
                    endpoint_id=endpoint.id,
                    error_kind="unsafe_workspace",
                    retryable=False,
                )

            prompt_payload = self._build_stdin(task)
            override = self.cli_overrides.get(endpoint.cli)
            if override:
                cmd = list(override)
                stdin_bytes = prompt_payload.encode("utf-8")
            elif endpoint.cli == "agy":
                if self.workspace_dir is None:
                    prompt_payload = (
                        "Do not invoke any tools, shell commands, or MCP servers; "
                        "answer strictly from the prompt below.\n\n"
                        + prompt_payload
                    )
                if len(prompt_payload) > 28000:
                    prompt_file = work_dir / "_testagent_prompt.txt"
                    prompt_file.write_text(prompt_payload, encoding="utf-8")
                    arg_prompt = (
                        "Read _testagent_prompt.txt in the current directory and follow its instructions "
                        "exactly. Output only the requested response."
                    )
                else:
                    arg_prompt = prompt_payload
                cmd = build_cli_command("agy", work_dir, prompt_text=arg_prompt)
                stdin_bytes = b""
            else:
                allow_read = bool(self.workspace_dir is not None and task.role == "explore")
                cmd = build_cli_command(endpoint.cli, work_dir, allow_read_tools=allow_read)
                stdin_bytes = prompt_payload.encode("utf-8")

            try:
                proc = subprocess.Popen(
                    cmd,
                    cwd=str(work_dir),
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
            except FileNotFoundError as exc:
                raise ModelGatewayError(
                    f"CLI binary '{cmd[0]}' unavailable for '{endpoint.id}'",
                    endpoint_id=endpoint.id,
                    error_kind="cli_unavailable",
                    retryable=False,
                ) from exc

            try:
                out_b, _err_b = proc.communicate(input=stdin_bytes, timeout=endpoint.timeout_s)
            except subprocess.TimeoutExpired as exc:
                _kill_process_tree(proc)
                proc.communicate()
                raise ModelGatewayError(
                    f"agent_cli timed out after {endpoint.timeout_s}s for '{endpoint.id}'",
                    endpoint_id=endpoint.id,
                    error_kind="timeout",
                    retryable=True,
                ) from exc

            rc = int(proc.returncode if proc.returncode is not None else -1)
            if rc != 0:
                raise ModelGatewayError(
                    f"agent_cli exited with code {rc} for '{endpoint.id}'",
                    endpoint_id=endpoint.id,
                    error_kind="cli_error",
                    retryable=True,
                )

            out_text = out_b.decode("utf-8", errors="replace")
            tokens_in = 0
            tokens_out = 0
            if not override:
                out_text, tokens_in, tokens_out = _parse_cli_json_output(endpoint.cli, out_text, endpoint.id)

            return ModelResult(
                text=out_text,
                endpoint_id=endpoint.id,
                tier=endpoint.tier,
                model=endpoint.model or endpoint.cli,
                tokens_in=tokens_in,
                tokens_out=tokens_out,
            )
        finally:
            if prompt_file is not None and prompt_file.exists():
                prompt_file.unlink()
            if temp_created:
                _rmtree_quiet(work_dir)
