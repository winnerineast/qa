"""Offline tests for v0.6 W4: API contract drift, sensitive payload key leaks, and security headers."""

from __future__ import annotations

import json
from pathlib import Path
import sys

import pytest

from testagent.contracts import CommandsConfig, TargetProfile, UiApiContractConfig, UiConfig, UiViewportConfig
from testagent.probes import ProbeContext, UiSmokeProbe
from testagent.store import FindingsStore
from testagent.ui import check_playwright_available

_API_SEC_SERVER_PY = '''
import http.server
import json
import sys

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass
    def do_GET(self):
        if self.path == "/api/profile":
            body = json.dumps({"user": {"id": 1, "password_hash": "scrypt$secret$123", "debug_token": "x"}}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/secure":
            body = b"<!doctype html><html><body><h1>Secure Page</h1></body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)
            return
        body = b"""<!doctype html><html><body>
<h1>Dashboard</h1>
<script>fetch('/api/profile').then(r => r.json()).catch(() => {});</script>
</body></html>"""
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body)

http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
'''


def test_api_contract_drift_sensitive_leak_and_security_headers(tmp_path: Path) -> None:
    ok, reason = check_playwright_available()
    if not ok:
        pytest.skip(f"Playwright browser unavailable: {reason}")

    repo = tmp_path / "api_sec_repo"
    sb = tmp_path / "api_sec_sb"
    for d in (repo, sb):
        d.mkdir(parents=True, exist_ok=True)
        (d / "server.py").write_text(_API_SEC_SERVER_PY, encoding="utf-8")

    prof = TargetProfile(
        name="v06_api_sec",
        repo=str(repo),
        commands=CommandsConfig(full_suite=["pytest", "-q"], targeted=["pytest", "-q"]),
        ui=UiConfig(
            start_cmd=[sys.executable, "server.py", "{port}"],
            ready_url="/",
            routes=["/", "/secure"],
            viewports=[UiViewportConfig(name="desktop", width=1024, height=700)],
            check_security_headers=True,
            api_contracts=[
                UiApiContractConfig(
                    path_prefix="/api/profile",
                    required_keys=["user", "display_name"],
                    forbidden_keys=["debug_token"],
                )
            ],
        ),
    )

    with FindingsStore("v06_api_sec") as store:
        out = UiSmokeProbe().run(
            ProbeContext(profile=prof, exec_dir=sb, target_sha="apisha1", run_id="r_api", store=store)
        )
        assert out.status == "ok"
        assert out.summary["api_responses_observed"] >= 1

        by_rule = {f.rule_id: f for f in out.findings}
        assert "ui_api_sensitive_leak" in by_rule
        # Zero-content invariant: value "scrypt$secret$123" must never appear in finding evidence.
        assert "scrypt$secret$123" not in by_rule["ui_api_sensitive_leak"].evidence[0].detail

        assert "ui_api_contract_drift" in by_rule
        drift_detail = by_rule["ui_api_contract_drift"].evidence[0].detail
        assert "display_name" in drift_detail
        assert "debug_token" in drift_detail

        assert by_rule["ui_security_header"].category == "security"
        sec_hdr_paths = {f.path for f in out.findings if f.rule_id == "ui_security_header"}
        assert "/" in sec_hdr_paths
        assert "/secure" not in sec_hdr_paths
