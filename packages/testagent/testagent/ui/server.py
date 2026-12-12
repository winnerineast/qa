"""Hermetic loopback app-server lifecycle manager inside ExecSandbox."""

from __future__ import annotations

from collections import deque
import http.client
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

from testagent.contracts import TargetProfile, is_loopback_host
from testagent.sandbox.runner import _kill_process_tree, _mask_secrets, resolve_sandbox_python_executable

_MAX_LOG_LINES = 400
_MAX_LOG_CHARS = 65536


def allocate_ephemeral_port() -> int:
    """Allocate a free ephemeral TCP port bound on 127.0.0.1."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class SandboxAppServer:
    """Context-managed loopback web server launched exclusively inside `exec_dir`."""

    def __init__(self, profile: TargetProfile, exec_dir: Path) -> None:
        self.profile = profile
        self.exec_dir = exec_dir
        self.port: int | None = None
        self.base_url: str = ""
        self._proc: subprocess.Popen[bytes] | None = None
        self._reader_thread: threading.Thread | None = None
        self._log_lines: deque[str] = deque(maxlen=_MAX_LOG_LINES)
        self._lock = threading.Lock()

    @property
    def log_tail(self) -> str:
        """Return secret-masked tail of combined server stdout/stderr."""
        with self._lock:
            joined = "".join(self._log_lines)
        return _mask_secrets(joined[-_MAX_LOG_CHARS:])

    def _pump_output(self, pipe) -> None:
        try:
            while True:
                line = pipe.readline()
                if not line:
                    break
                decoded = line.decode("utf-8", errors="replace")
                with self._lock:
                    self._log_lines.append(decoded)
        except Exception:
            pass
        finally:
            try:
                pipe.close()
            except Exception:
                pass

    def __enter__(self) -> str:
        exec_res = self.exec_dir.resolve()
        repo_res = Path(self.profile.repo).resolve()
        if exec_res == repo_res or repo_res in exec_res.parents:
            raise ValueError(f"Refusing to boot UI server inside target repo '{repo_res}' (exec_dir='{exec_res}')")

        ui_cfg = self.profile.ui
        if not ui_cfg.start_cmd:
            if not ui_cfg.base_url:
                raise ValueError("UiConfig requires 'start_cmd' or 'base_url'")
            if not ui_cfg.allow_non_loopback and not is_loopback_host(ui_cfg.base_url):
                raise ValueError(f"Refusing non-loopback ui.base_url '{ui_cfg.base_url}'")
            self.base_url = ui_cfg.base_url.rstrip("/")
            return self.base_url

        self.port = allocate_ephemeral_port()
        self.base_url = f"http://127.0.0.1:{self.port}"
        cmd = [
            tok.replace("{port}", str(self.port)).replace("{host}", "127.0.0.1")
            for tok in ui_cfg.start_cmd
        ]
        if cmd and cmd[0] in {"python", "python3"}:
            venv_py = resolve_sandbox_python_executable(repo_res)
            if venv_py:
                cmd[0] = venv_py

        env = os.environ.copy()
        for var in self.profile.env.unset:
            env.pop(var, None)
        for k, v in ui_cfg.env.items():
            env[k] = str(v).replace("{port}", str(self.port)).replace("{host}", "127.0.0.1")

        self._proc = subprocess.Popen(
            cmd,
            cwd=str(exec_res),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        if self._proc.stdout is not None:
            self._reader_thread = threading.Thread(target=self._pump_output, args=(self._proc.stdout,), daemon=True)
            self._reader_thread.start()

        ready_path = ui_cfg.ready_url if ui_cfg.ready_url.startswith("/") else f"/{ui_cfg.ready_url}"
        ready_url = f"{self.base_url}{ready_path}"
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        deadline = time.monotonic() + float(ui_cfg.ready_timeout_s)

        while True:
            rc = self._proc.poll()
            if rc is not None:
                self._cleanup()
                raise RuntimeError(f"SandboxAppServer exited early with code {rc}: {self.log_tail[-1024:]}")

            try:
                with opener.open(ready_url, timeout=1.5) as resp:
                    if int(getattr(resp, "status", 200)) < 500:
                        return self.base_url
            except urllib.error.HTTPError as exc:
                if exc.code < 500:
                    return self.base_url
            except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError):
                pass

            if time.monotonic() >= deadline:
                self._cleanup()
                raise TimeoutError(
                    f"SandboxAppServer did not become ready at {ready_url} within {ui_cfg.ready_timeout_s}s: "
                    f"{self.log_tail[-1024:]}"
                )
            time.sleep(0.1)

    def _cleanup(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is not None and proc.poll() is None:
            _kill_process_tree(proc)
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3.0)
        if self._reader_thread is not None:
            self._reader_thread.join(timeout=2.0)
            self._reader_thread = None

    def __exit__(self, *args: object) -> None:
        self._cleanup()
