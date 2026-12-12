"""Offline tests for v0.5 Milestone V2 SPA Feature Map crawl, deterministic precondition replay, and diff subgraph."""

from __future__ import annotations

import json
from pathlib import Path
import re
import subprocess
import sys

import pytest

from testagent.contracts import (
    BudgetConfig,
    CommandsConfig,
    ModelEndpoint,
    ModelResult,
    ModelTask,
    TargetProfile,
    Tier,
    UiConfig,
    UiPersonaConfig,
    UiViewportConfig,
)
from testagent.gateway.budget import BudgetTracker
from testagent.gateway.router import TieredRouter
from testagent.privacy import EgressAuditor, EgressGuard, FilterPipeline, PermissionMatrix, Rehydrator, TokenVault
from testagent.probes import ProbeContext, UiSmokeProbe, UiUserSimProbe
from testagent.sandbox import ExecSandbox
from testagent.store import FindingsStore
from testagent.ui import (
    BrowserSession,
    SandboxAppServer,
    check_playwright_available,
    crawl_feature_map,
    save_feature_map,
    select_impacted_routes,
)

_SPA_SERVER_PY = '''from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import sys
from urllib.parse import parse_qs

def _authed(headers):
    return "session=ok" in (headers.get("Cookie") or "")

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
        if self.path == "/login":
            self._html(200, """<!doctype html><html><head><title>Login</title></head><body>
<h1>Sign In</h1>
<form method="post" action="/login">
  <label for="email">Email</label>
  <input id="email" name="email" type="email" required />
  <label for="pw">Password</label>
  <input id="pw" name="password" type="password" required />
  <button type="submit">Login</button>
</form></body></html>""")
            return
        if self.path == "/secret-panel":
            if not _authed(self.headers):
                self.send_response(302)
                self.send_header("Location", "/login")
                self.end_headers()
                return
            self._html(200, """<!doctype html><html><head><title>Secret Panel</title></head><body>
<h1>Secret Panel Loaded</h1>
<button id="brokenPanelBtn" type="button" onclick="document.getElementById('out').innerText='Buggy Output'">Run Report</button>
<div id="out">Ready</div>
</body></html>""")
            return
        self._html(200, """<!doctype html><html><head><title>SPA Home</title></head><body>
<h1>SPA Portal</h1>
<a href="/login">Sign In</a>
<a href="/secret-panel">Secret Panel</a>
<button id="tabReports" role="tab" type="button" onclick="document.getElementById('tabArea').innerHTML='<h2>Reports View</h2>'">Reports</button>
<button id="openHelp" type="button" onclick="document.getElementById('helpDlg').style.display='block'">Open Help</button>
<div id="tabArea">Default Tab</div>
<div id="helpDlg" role="dialog" style="display:none;border:1px solid #333;padding:8px;">
  <p>Help Guide</p>
</div>
<script>
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') document.getElementById('helpDlg').style.display = 'none';
  });
</script>
</body></html>""")
    def do_POST(self):
        ln = int(self.headers.get("Content-Length") or "0")
        form = parse_qs(self.rfile.read(ln).decode("utf-8", errors="replace"), keep_blank_values=True)
        email = (form.get("email") or [""])[0].strip()
        pw = (form.get("password") or [""])[0]
        if email and "@" in email and pw == "ValidPass!2026":
            self.send_response(302)
            self.send_header("Set-Cookie", "session=ok; Path=/")
            self.send_header("Location", "/secret-panel")
            self.end_headers()
            return
        self._html(200, "<h1>Sign In</h1><p>Invalid login</p>")

if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
'''


class _SpaPanelDriver:
    driver_name = "mock"

    def __init__(self) -> None:
        self.calls = 0
        self.last_prompt = ""

    def invoke(self, endpoint: ModelEndpoint, task: ModelTask, api_key: str | None = None) -> ModelResult:
        self.calls += 1
        self.last_prompt = task.prompt
        if self.calls == 1:
            m = re.search(r'\[ref=(e\d+)\]\s+button\s+"Run Report"', task.prompt)
            ref = m.group(1) if m else "e1"
            reply = {"action": "click", "ref": ref}
        else:
            reply = {
                "action": "report_issue",
                "expected_text": "Clean Output",
                "title": "Secret panel shows Buggy Output after clicking Run Report",
                "explanation": "Reproduced after deterministic login precondition replay",
            }
        return ModelResult(text=json.dumps(reply), endpoint_id=endpoint.id, tier=endpoint.tier, model=endpoint.model or "mock")


def test_spa_button_modal_crawl_precondition_replay_and_diff_subgraph(tmp_path: Path) -> None:
    ok, reason = check_playwright_available()
    if not ok:
        pytest.skip(f"Playwright browser unavailable in environment: {reason}")

    repo = tmp_path / "spa_repo"
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "tests").mkdir()
    (repo / "tests" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "app.py").write_text(_SPA_SERVER_PY, encoding="utf-8")
    (repo / "login_view.py").write_text('ROUTE = "/login"\n', encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "base"], check=True, capture_output=True)
    base_sha = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
    (repo / "login_view.py").write_text('ROUTE = "/login"  # changed\n', encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "login_view.py"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "touch login view"], check=True, capture_output=True)
    head_sha = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()

    prof = TargetProfile(
        name="v2_spa",
        repo=str(repo),
        commands=CommandsConfig(full_suite=["pytest", "-q"], targeted=["pytest", "-q"]),
        ui=UiConfig(
            start_cmd=[sys.executable, "app.py", "{port}"],
            ready_url="/",
            routes=["/", "/login"],
            viewports=[UiViewportConfig(name="desktop", width=1280, height=720)],
            personas=[
                UiPersonaConfig(
                    id="panel_tester",
                    role="admin",
                    goal="Run report on /secret-panel",
                    start_route="/secret-panel",
                    max_steps=4,
                )
            ],
        ),
    )

    with ExecSandbox(prof, head_sha) as sb:
        with SandboxAppServer(prof, sb) as base_url:
            with BrowserSession(base_url) as bs:
                fm = crawl_feature_map(bs, target="v2_spa", seed_routes=["/"], max_states=15)
        save_feature_map(fm)

        triggers = [e.trigger for e in fm.edges]
        assert any("click:Reports" in t for t in triggers)
        assert any("click:Open Help" in t for t in triggers)
        assert any(t == "press:Escape" and e.outcome_kind == "cancel_back" for e in fm.edges for t in [e.trigger])
        assert select_impacted_routes(fm, ["login_view.py"], repo, rev=head_sha) == ["/login"]

        with FindingsStore("v2_spa") as store, TokenVault("v2_spa", db_path=tmp_path / "vv2.db", salt=b"v" * 32) as vault:
            smoke_diff = UiSmokeProbe().run(
                ProbeContext(
                    profile=prof,
                    exec_dir=sb,
                    target_sha=head_sha,
                    run_id="r_diff",
                    store=store,
                    diff_range=f"{base_sha}..{head_sha}",
                    diff_only=True,
                )
            )
            assert smoke_diff.summary["diff_only_routes"] == ["/login"]

            ep_exp = ModelEndpoint(id="exp-t0", tier=Tier.T0_LOCAL, driver="mock", model="m1", roles=["explore"], family="local")
            pipe = FilterPipeline(matrix=PermissionMatrix.load(), vault=vault, profile=prof)
            guard = EgressGuard(
                pipeline=pipe,
                auditor=EgressAuditor(matrix=PermissionMatrix.load()),
                file_reader=lambda rel: (sb / rel).read_text(encoding="utf-8"),
                ledger=store,
                run_id="r_sim_v2",
            )
            driver = _SpaPanelDriver()
            sim_out = UiUserSimProbe().run(
                ProbeContext(
                    profile=prof,
                    exec_dir=sb,
                    target_sha=head_sha,
                    run_id="r_sim_v2",
                    store=store,
                    router=TieredRouter(endpoints=[ep_exp], drivers={"mock": driver}, guard=guard, budget=BudgetTracker(BudgetConfig())),
                    rehydrator=Rehydrator(vault),
                    max_tier=Tier.T0_LOCAL,
                )
            )
            assert sim_out.summary["preconditions_executed"] >= 1
            assert sim_out.summary["proven"] == 1
            assert "Secret Panel Loaded" in driver.last_prompt
