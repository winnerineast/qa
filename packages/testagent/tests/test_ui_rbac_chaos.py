"""Offline tests for v0.5 Milestone V3 RBAC auth storage_state, Chaos UX, and modal/CWV checks."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from testagent.contracts import CommandsConfig, TargetProfile, UiAuthRoleConfig, UiConfig, UiViewportConfig
from testagent.probes import ProbeContext, UiSmokeProbe
from testagent.store import FindingsStore
from testagent.ui import check_playwright_available

_RBAC_CHAOS_SERVER_PY = '''from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import sys
from urllib.parse import parse_qs

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return
    def _html(self, status: int, body: str, extra_headers=None):
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))
    def do_GET(self):
        authed = "session=admin" in (self.headers.get("Cookie") or "")
        if self.path == "/api/data":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"items": ["one"]}')
            return
        if self.path == "/admin":
            # Intentional RBAC bypass bug: returns 200 to anonymous users!
            self._html(200, "<h1>Admin Console (Leaked)</h1>")
            return
        if self.path == "/protected":
            if not authed:
                self.send_response(302)
                self.send_header("Location", "/login")
                self.end_headers()
                return
            self._html(200, "<h1>Protected Member Area</h1>")
            return
        if self.path == "/login":
            self._html(200, """<!doctype html><html><head><title>Login</title></head><body>
<form method="post" action="/login">
  <label for="email">Email</label>
  <input id="email" name="email" type="email" />
  <label for="password">Password</label>
  <input id="password" name="password" type="password" />
  <button type="submit">Login</button>
</form></body></html>""")
            return
        if self.path == "/chaos":
            self._html(200, """<!doctype html><html><head><title>Chaos & Modal</title></head><body>
<h1>Dashboard</h1>
<div id="stuckModal" role="dialog" style="display:block;width:120px;height:60px;">Modal</div>
<div id="panel">Loading...</div>
<script>
  fetch('/api/data')
    .then((r) => { if (!r.ok) throw new Error('HTTP_' + r.status); return r.json(); })
    .then((d) => { document.getElementById('panel').innerText = d.items.join(','); });
</script>
</body></html>""")
            return
        self._html(200, "<h1>Home</h1><a href='/login'>Login</a><a href='/chaos'>Chaos</a>")

    def do_POST(self):
        ln = int(self.headers.get("Content-Length") or "0")
        form = parse_qs(self.rfile.read(ln).decode("utf-8", errors="replace"), keep_blank_values=True)
        pw = (form.get("password") or [""])[0]
        if pw == "AdminPass!1":
            self.send_response(302)
            self.send_header("Set-Cookie", "session=admin; Path=/")
            self.send_header("Location", "/protected")
            self.end_headers()
            return
        self._html(200, "<h1>Login failed</h1>")

if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
'''


def test_rbac_storage_state_chaos_503_and_modal_focus_trap(tmp_path: Path) -> None:
    ok, reason = check_playwright_available()
    if not ok:
        pytest.skip(f"Playwright browser unavailable in environment: {reason}")

    repo = tmp_path / "v3_repo"
    sb = tmp_path / "v3_sb"
    for d in (repo, sb):
        d.mkdir(parents=True, exist_ok=True)
        (d / "server.py").write_text(_RBAC_CHAOS_SERVER_PY, encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)

    prof = TargetProfile(
        name="v3_rbac_chaos",
        repo=str(repo),
        commands=CommandsConfig(full_suite=["pytest", "-q"], targeted=["pytest", "-q"]),
        ui=UiConfig(
            start_cmd=[sys.executable, "server.py", "{port}"],
            ready_url="/",
            routes=["/chaos"],
            viewports=[UiViewportConfig(name="desktop", width=1280, height=720)],
            auth_roles=[
                UiAuthRoleConfig(
                    name="admin",
                    login_route="/login",
                    credentials={"email": "admin@example.test", "password": "AdminPass!1"},
                    protected_routes=["/protected", "/admin"],
                )
            ],
            chaos_fault_api=True,
            verify_reload_persistence=True,
        ),
    )

    with FindingsStore("v3_rbac_chaos") as store:
        out = UiSmokeProbe().run(
            ProbeContext(profile=prof, exec_dir=sb, target_sha="v3sha111", run_id="r_v3", store=store)
        )
        assert out.status == "ok"
        assert out.summary["rbac_checked"] == 2
        assert out.summary["chaos_checked"] >= 1
        rules = {(f.rule_id, f.path) for f in out.findings}
        assert ("ui_rbac_bypass", "/admin") in rules
        assert ("ui_rbac_bypass", "/protected") not in rules
        assert ("ui_auth_login_failed", "/protected") not in rules
        assert ("ui_chaos_crash", "/chaos") in rules
        assert ("ui_modal_focus_trap", "/chaos") in rules
