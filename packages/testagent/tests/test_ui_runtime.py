"""Offline tests for v0.4 Milestone U2 SandboxAppServer, BrowserSession, and AriaSnapshot."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import socket
import sys
import urllib.request

import pytest

from testagent.contracts import CommandsConfig, TargetProfile, Tier, UiConfig, UiViewportConfig
from testagent.privacy import FilterPipeline, PermissionMatrix, TokenVault
from testagent.ui import BrowserSession, SandboxAppServer, UiToolUnavailable, capture_aria_snapshot, check_playwright_available

_DEMO_SERVER_PY = '''
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import sys

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return
    def do_GET(self):
        if self.path == "/api/fail":
            self.send_response(500)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"error": "boom"}')
            return
        if self.path == "/login":
            body = """<!doctype html><html><head><title>Login</title></head><body>
<h1>Sign In to AcmeCorp</h1>
<p>Support: alice@example.com</p>
<form method="post">
  <label for="email">Work Email</label>
  <input id="email" name="email" type="email" required />
  <label for="pw">Password</label>
  <input id="pw" name="password" type="password" value="hunter2" required />
  <button type="submit">Login</button>
  <a href="/">Cancel</a>
</form></body></html>"""
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(body.encode("utf-8"))
            return
        body = """<!doctype html><html><head><title>Home</title></head><body>
<h1>Welcome Home</h1>
<a href="/login">Sign In</a>
<img src="https://external.invalid/pixel.png" alt="tracker" />
<script>
  console.error("demo boom");
  fetch("/api/fail");
</script>
</body></html>"""
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))

if __name__ == "__main__":
    port = int(sys.argv[1])
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    srv.serve_forever()
'''


def _setup_demo_repo_and_sandbox(tmp_path: Path) -> tuple[Path, Path, TargetProfile]:
    repo = tmp_path / "target_repo"
    sb = tmp_path / "sandbox_exec"
    for d in (repo, sb):
        d.mkdir(parents=True, exist_ok=True)
        (d / "server.py").write_text(_DEMO_SERVER_PY, encoding="utf-8")
    prof = TargetProfile(
        name="u2_demo",
        repo=str(repo),
        commands=CommandsConfig(full_suite=["pytest", "-q"], targeted=["pytest", "-q"]),
        ui=UiConfig(
            start_cmd=[sys.executable, "server.py", "{port}"],
            ready_url="/",
            ready_timeout_s=10.0,
        ),
    )
    return repo, sb, prof


def test_sandbox_app_server_starts_polls_isolates_and_cleans_up(tmp_path: Path) -> None:
    repo, sb, prof = _setup_demo_repo_and_sandbox(tmp_path)

    with pytest.raises(ValueError, match="target repo"):
        with SandboxAppServer(prof, repo):
            pass

    captured_port: int | None = None
    with SandboxAppServer(prof, sb) as base_url:
        assert base_url.startswith("http://127.0.0.1:")
        captured_port = int(base_url.rsplit(":", 1)[1])
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"{base_url}/", timeout=3.0) as resp:
            assert resp.status == 200
            assert b"Welcome Home" in resp.read()

    assert captured_port is not None
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as chk:
        chk.settimeout(0.5)
        assert chk.connect_ex(("127.0.0.1", captured_port)) != 0


def test_playwright_unavailable_raises_explicit_error(monkeypatch: pytest.MonkeyPatch) -> None:
    orig_find_spec = importlib.util.find_spec
    monkeypatch.setattr(
        importlib.util,
        "find_spec",
        lambda name, package=None: None if name == "playwright" else orig_find_spec(name, package),
    )
    ok, reason = check_playwright_available()
    assert not ok
    assert reason == "playwright_not_installed"

    with pytest.raises(UiToolUnavailable, match="playwright"):
        with BrowserSession("http://127.0.0.1:8000"):
            pass


def test_browser_session_loopback_fence_telemetry_and_aria_snapshot(tmp_path: Path) -> None:
    ok, reason = check_playwright_available()
    if not ok:
        pytest.skip(f"Playwright browser unavailable in environment: {reason}")

    _repo, sb, prof = _setup_demo_repo_and_sandbox(tmp_path)
    matrix = PermissionMatrix.load()

    with SandboxAppServer(prof, sb) as base_url:
        with BrowserSession(base_url) as bs:
            with bs.open_page(UiViewportConfig(name="desktop", width=1280, height=800)) as mp:
                mp.page.goto(f"{base_url}/", wait_until="networkidle")
                home_snap = capture_aria_snapshot(mp.page)
                assert home_snap.route == "/"
                assert "external.invalid" in mp.telemetry.blocked_external_origins
                assert any("demo boom" in ce.text for ce in mp.telemetry.console_errors)
                assert any(nf.status == 500 and "/api/fail" in nf.url for nf in mp.telemetry.network_failures)

                mp.page.click("a[href='/login']")
                mp.page.wait_for_url("**/login")
                login_snap = capture_aria_snapshot(mp.page)
                assert login_snap.route == "/login"
                assert login_snap.aria_signature != home_snap.aria_signature
                field_map = {f.name: f for f in login_snap.form_fields}
                assert "email" in field_map and field_map["email"].required is True
                assert "password" in field_map and field_map["password"].field_type == "password"

                pw_nodes = [n for n in login_snap.nodes if n.input_type == "password"]
                assert pw_nodes and pw_nodes[0].value == "[PASSWORD]"

                with TokenVault("u2_demo", db_path=tmp_path / "v_u2.db", salt=b"u" * 32) as vault:
                    pipe = FilterPipeline(matrix=matrix, vault=vault, profile=prof, wordlist_terms=["AcmeCorp"])
                    rendered = login_snap.render_for_model(pipeline=pipe, tier=Tier.T3_PUBLIC)
                    assert "[ref=e" in rendered
                    assert "alice@example.com" not in rendered
                    assert "AcmeCorp" not in rendered
                    assert "hunter2" not in rendered
