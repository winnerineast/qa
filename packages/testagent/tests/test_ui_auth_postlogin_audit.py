"""Offline tests for v0.7 X4: authenticated post-login API audit and FeatureMap extension."""

from __future__ import annotations

from pathlib import Path
import sys

import pytest

from testagent.contracts import (
    CommandsConfig,
    TargetProfile,
    UiApiContractConfig,
    UiAuthRoleConfig,
    UiConfig,
    UiViewportConfig,
)
from testagent.probes import ProbeContext, UiSmokeProbe
from testagent.store import FindingsStore
from testagent.ui import check_playwright_available, load_feature_map

_AUTH_AUDIT_SERVER_PY = '''
import http.server
import json
import sys

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass
    def _authed(self) -> bool:
        return "ta_auth=1" in str(self.headers.get("Cookie", ""))
    def do_GET(self):
        if self.path == "/app":
            if not self._authed():
                self.send_response(302)
                self.send_header("Location", "/login")
                self.end_headers()
                return
            body = b"""<!doctype html><html><head><title>Portal</title></head><body>
<main><h1>Member Portal</h1><div id="meStatus">Loading...</div></main>
<script>fetch('/api/me').then(r => r.json()).then(d => { document.getElementById('meStatus').innerText = 'OK'; }).catch(() => {});</script>
</body></html>"""
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/api/me":
            if not self._authed():
                self.send_response(401)
                self.end_headers()
                return
            body = json.dumps({"id": 7, "private_key": "pem_secret_blob"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = b"""<!doctype html><html><head><title>Sign In</title></head><body>
<h1>Login</h1>
<form method="post" action="/login">
  <input id="email" name="email" type="email" />
  <input id="password" name="password" type="password" />
  <button type="submit">Sign In</button>
</form></body></html>"""
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body)
    def do_POST(self):
        ln = int(self.headers.get("Content-Length") or "0")
        _ = self.rfile.read(ln)
        self.send_response(302)
        self.send_header("Set-Cookie", "ta_auth=1; Path=/")
        self.send_header("Location", "/app")
        self.end_headers()

http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
'''


def test_postlogin_api_audit_and_feature_map_extension(tmp_path: Path) -> None:
    ok, reason = check_playwright_available()
    if not ok:
        pytest.skip(f"Playwright browser unavailable: {reason}")

    repo = tmp_path / "x4_repo"
    sb = tmp_path / "x4_sb"
    for d in (repo, sb):
        d.mkdir(parents=True, exist_ok=True)
        (d / "server.py").write_text(_AUTH_AUDIT_SERVER_PY, encoding="utf-8")

    prof = TargetProfile(
        name="v07_x4",
        repo=str(repo),
        commands=CommandsConfig(full_suite=["pytest", "-q"], targeted=["pytest", "-q"]),
        ui=UiConfig(
            start_cmd=[sys.executable, "server.py", "{port}"],
            ready_url="/login",
            routes=["/login"],
            viewports=[UiViewportConfig(name="desktop", width=1024, height=700)],
            auth_roles=[
                UiAuthRoleConfig(
                    name="member",
                    login_route="/login",
                    credentials={"email": "member@example.test", "password": "Pass!2026"},
                    protected_routes=["/app"],
                )
            ],
            api_contracts=[UiApiContractConfig(path_prefix="/api/me", required_keys=["id", "role"])],
        ),
    )

    with FindingsStore("v07_x4") as store:
        out = UiSmokeProbe().run(
            ProbeContext(profile=prof, exec_dir=sb, target_sha="x4sha", run_id="r_x4", store=store)
        )
        assert out.status == "ok"
        assert out.summary["api_responses_observed"] >= 1
        by_rule = {f.rule_id: f for f in out.findings}
        assert "ui_rbac_bypass" not in by_rule
        assert "ui_auth_login_failed" not in by_rule
        assert "ui_api_sensitive_leak" in by_rule
        assert "pem_secret_blob" not in by_rule["ui_api_sensitive_leak"].evidence[0].detail
        assert "ui_api_contract_drift" in by_rule
        assert "role" in by_rule["ui_api_contract_drift"].evidence[0].detail

    fm = load_feature_map("v07_x4")
    assert fm is not None
    auth_nodes = [s for s in fm.states if s.route == "/app" and "auth:member" in s.preconditions]
    assert len(auth_nodes) == 1
    assert any(e.outcome_kind == "auth_or_permission" and e.status == "verified" for e in fm.edges)
