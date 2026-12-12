"""End-to-end offline acceptance suite for v0.4 UI/UX simulation & Feature Map."""

from __future__ import annotations

import difflib
import json
from pathlib import Path
import re
import subprocess
import sys
import tomllib

import pytest

from testagent.config import detect_repo_profile, render_profile_toml
from testagent.contracts import (
    AuditBlocked,
    BudgetConfig,
    CommandsConfig,
    ModelEndpoint,
    ModelResult,
    ModelTask,
    RunRecord,
    TargetProfile,
    Tier,
    UiConfig,
    UiPersonaConfig,
    UiViewportConfig,
)
from testagent.feedback import run_fix_loop, write_report
from testagent.gateway.budget import BudgetTracker
from testagent.gateway.router import TieredRouter
from testagent.paths import get_target_dir
from testagent.privacy import EgressAuditor, EgressGuard, FilterPipeline, PermissionMatrix, Rehydrator, TokenVault
from testagent.probes import ProbeContext, UiSmokeProbe, UiUserSimProbe
from testagent.sandbox import ExecSandbox
from testagent.store import FindingsStore
from testagent.ui import check_playwright_available

_FULL_APP_PY = '''from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import sys
from urllib.parse import parse_qs

CONFIRM_BANNER = "Error: Total is NaN"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return
    def _html(self, status: int, body: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))
    def do_GET(self):
        if self.path == "/broken.png":
            self._html(404, "missing")
            return
        if self.path == "/login":
            self._html(200, """<!doctype html><html><head><title>Login</title></head><body>
<h1>Sign In to AcmeCorp</h1>
<p>Contact: alice@example.com</p>
<form method="post" action="/login">
  <label for="email">Work Email</label>
  <input id="email" name="email" type="email" required />
  <label for="pw">Password</label>
  <input id="pw" name="password" type="password" required />
  <button id="loginBtn" type="submit">Login</button>
  <a href="/">Cancel</a>
</form></body></html>""")
            return
        if self.path == "/landing":
            self._html(200, f"""<!doctype html><html><head><title>Landing</title></head><body>
<h1>{CONFIRM_BANNER}</h1>
<a href="/settings">Settings</a>
</body></html>""")
            return
        if self.path == "/settings":
            self._html(200, """<!doctype html><html><head><title>Settings</title></head><body>
<h1>Settings</h1>
<a href="/landing">Back</a>
</body></html>""")
            return
        self._html(200, """<!doctype html><html><head><title>Home</title>
<style>body{margin:0;}.overflow{width:900px;height:12px;}</style></head><body>
<h1>Home</h1>
<div class="overflow">wide</div>
<img src="/broken.png" alt="logo" />
<a href="/login">Sign In</a>
</body></html>""")
    def do_POST(self):
        ln = int(self.headers.get("Content-Length") or "0")
        form = parse_qs(self.rfile.read(ln).decode("utf-8", errors="replace"), keep_blank_values=True)
        email = (form.get("email") or [""])[0].strip()
        pw = (form.get("password") or [""])[0]
        if not email or "@" not in email:
            self._html(200, """<!doctype html><html><head><title>Login</title></head><body>
<h1>Sign In</h1><p role="alert">Error: invalid email</p>
<form method="post" action="/login">
  <input id="email" name="email" type="email" required />
  <input id="pw" name="password" type="password" required />
  <button id="loginBtn" type="submit">Login</button>
  <a href="/">Cancel</a>
</form></body></html>""")
            return
        if pw != "ValidPass!2026":
            self._html(200, """<!doctype html><html><head><title>Login</title></head><body>
<h1>Sign In</h1><p role="alert">Invalid credentials</p>
<form method="post" action="/login">
  <input id="email" name="email" type="email" required />
  <input id="pw" name="password" type="password" required />
  <button id="loginBtn" type="submit">Login</button>
  <a href="/">Cancel</a>
</form></body></html>""")
            return
        self.send_response(302)
        self.send_header("Location", "/landing")
        self.end_headers()

if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
'''


class _UiE2EDriver:
    driver_name = "mock"

    def __init__(self) -> None:
        self.explore_steps = 0
        self.prompts_seen: list[str] = []

    def invoke(self, endpoint: ModelEndpoint, task: ModelTask, api_key: str | None = None) -> ModelResult:
        self.prompts_seen.append(task.prompt)
        if task.role == "coder":
            fixed = _FULL_APP_PY.replace('CONFIRM_BANNER = "Error: Total is NaN"', 'CONFIRM_BANNER = "Welcome Dashboard"')
            diff = "".join(
                difflib.unified_diff(
                    _FULL_APP_PY.splitlines(keepends=True),
                    fixed.splitlines(keepends=True),
                    fromfile="a/app.py",
                    tofile="b/app.py",
                    n=2,
                )
            )
            return ModelResult(
                text=json.dumps({"diff": diff, "explanation": "Show Welcome Dashboard on /landing"}),
                endpoint_id=endpoint.id,
                tier=endpoint.tier,
                model=endpoint.model or "mock",
            )

        self.explore_steps += 1
        if self.explore_steps == 1:
            m = re.search(r'\[ref=(e\d+)\]\s+textbox\s+"Work Email"', task.prompt)
            ref = m.group(1) if m else "e1"
            payload = {"action": "fill", "ref": ref, "value": "qa.user@example.test"}
        elif self.explore_steps == 2:
            m = re.search(r'\[ref=(e\d+)\]\s+textbox\s+"Password"', task.prompt)
            ref = m.group(1) if m else "e2"
            payload = {"action": "fill", "ref": ref, "value": "ValidPass!2026"}
        elif self.explore_steps == 3:
            m = re.search(r'\[ref=(e\d+)\]\s+button\s+"Login"', task.prompt)
            ref = m.group(1) if m else "e3"
            payload = {"action": "click", "ref": ref}
        else:
            payload = {
                "action": "report_issue",
                "expected_text": "Welcome Dashboard",
                "title": "Landing page shows Error: Total is NaN after login",
                "explanation": "Login redirect renders error banner instead of Welcome Dashboard",
            }
        return ModelResult(
            text=json.dumps(payload),
            endpoint_id=endpoint.id,
            tier=endpoint.tier,
            model=endpoint.model or "mock",
        )


def _git_commit(repo: Path, files: dict[str, str]) -> str:
    repo.mkdir(parents=True, exist_ok=True)
    for rel, txt in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(txt, encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)
    return subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()


def test_web_stack_autodetect_and_toml_roundtrip(tmp_path: Path) -> None:
    vite_repo = tmp_path / "vite_app"
    _git_commit(vite_repo, {"package.json": '{"devDependencies": {"vite": "^5.0.0"}}', "index.html": "<html/>"})
    v_prof, _ = detect_repo_profile(vite_repo)
    assert "vite" in v_prof.ui.start_cmd
    v_reloaded = TargetProfile.model_validate(tomllib.loads(render_profile_toml(v_prof)))
    assert v_reloaded.ui.start_cmd == v_prof.ui.start_cmd

    api_repo = tmp_path / "fastapi_app"
    _git_commit(api_repo, {"app.py": "from fastapi import FastAPI\napp = FastAPI()\n"})
    a_prof, _ = detect_repo_profile(api_repo)
    assert "uvicorn" in a_prof.ui.start_cmd and "app:app" in a_prof.ui.start_cmd
    a_reloaded = TargetProfile.model_validate(tomllib.loads(render_profile_toml(a_prof)))
    assert a_reloaded.ui.start_cmd == a_prof.ui.start_cmd


def test_full_ui_e2e_feature_map_report_privacy_and_fix_loop(tmp_path: Path) -> None:
    ok, reason = check_playwright_available()
    if not ok:
        pytest.skip(f"Playwright browser unavailable in environment: {reason}")

    repo = tmp_path / "u6_e2e_repo"
    sha = _git_commit(repo, {"tests/__init__.py": "", "app.py": _FULL_APP_PY})
    prof = TargetProfile(
        name="u6_e2e",
        repo=str(repo),
        commands=CommandsConfig(full_suite=["pytest", "-q"], targeted=["pytest", "-q"]),
        ui=UiConfig(
            start_cmd=[sys.executable, "app.py", "{port}"],
            ready_url="/",
            routes=["/"],
            viewports=[UiViewportConfig(name="mobile", width=390, height=640)],
            personas=[UiPersonaConfig(id="buyer", role="user", goal="Log in", start_route="/login", max_steps=6)],
        ),
    )

    matrix = PermissionMatrix.load()
    ep_exp_t3 = ModelEndpoint(id="exp-t3", tier=Tier.T3_PUBLIC, driver="mock", model="m3", roles=["explore"], family="openai")
    ep_coder_t0 = ModelEndpoint(id="coder-t0", tier=Tier.T0_LOCAL, driver="mock", model="m0", roles=["coder"], family="local")
    driver = _UiE2EDriver()

    with FindingsStore("u6_e2e") as store, TokenVault("u6_e2e", db_path=tmp_path / "v_u6.db", salt=b"u" * 32) as vault:
        pipe = FilterPipeline(matrix=matrix, vault=vault, profile=prof, wordlist_terms=["AcmeCorp"])
        auditor = EgressAuditor(matrix=matrix, wordlist_terms=["AcmeCorp"])
        with ExecSandbox(prof, sha) as sb:
            guard = EgressGuard(
                pipeline=pipe,
                auditor=auditor,
                file_reader=lambda rel: (sb / rel).read_text(encoding="utf-8"),
                ledger=store,
                run_id="r_u6",
            )

            # Fail-closed check: screenshots still denied at T3_PUBLIC
            with pytest.raises(AuditBlocked):
                guard.prepare(
                    ModelTask(role="explore", prompt="ui snap", payload_images=["x.png"], prompt_kind="ui_dom_tree"),
                    ep_exp_t3,
                )

            smoke_out = UiSmokeProbe().run(ProbeContext(profile=prof, exec_dir=sb, target_sha=sha, run_id="r_u6", store=store))
            assert smoke_out.status == "ok"
            smoke_rules = {f.rule_id for f in smoke_out.findings}
            assert {"ui_horizontal_overflow", "ui_broken_image"}.issubset(smoke_rules)

            sim_out = UiUserSimProbe().run(
                ProbeContext(
                    profile=prof,
                    exec_dir=sb,
                    target_sha=sha,
                    run_id="r_u6",
                    store=store,
                    router=TieredRouter(endpoints=[ep_exp_t3], drivers={"mock": driver}, guard=guard, budget=BudgetTracker(BudgetConfig())),
                    rehydrator=Rehydrator(vault),
                    max_tier=Tier.T3_PUBLIC,
                )
            )
            assert sim_out.status == "ok"
            assert sim_out.summary["proven"] == 1
            finding = sim_out.findings[0]
            store.upsert_finding(finding, "r_u6")

            # Verify DOM redaction sent to T3_PUBLIC hid alice@example.com and AcmeCorp
            assert all("alice@example.com" not in p and "AcmeCorp" not in p for p in driver.prompts_seen)

            run_rec = RunRecord(run_id="r_u6", target="u6_e2e", target_sha=sha, matrix_hash=matrix.matrix_hash)
            md_path, json_path = write_report(get_target_dir("u6_e2e") / "runs" / "r_u6", run_rec, [smoke_out, sim_out], store)
            md_text = md_path.read_text(encoding="utf-8")
            assert "## UI Feature Map & Coverage" in md_text
            assert "stateDiagram-v2" in md_text
            rpt_json = json.loads(json_path.read_text(encoding="utf-8"))
            assert rpt_json["ui_feature_map_coverage"]["total_states"] >= 4

            fix_res = run_fix_loop(
                finding,
                profile=prof,
                exec_dir=sb,
                output_dir=get_target_dir("u6_e2e") / "runs" / "fix_u6",
                router=TieredRouter(endpoints=[ep_coder_t0], drivers={"mock": driver}, guard=guard, budget=BudgetTracker(BudgetConfig())),
                rehydrator=Rehydrator(vault),
                store=store,
                run_id="r_u6_fix",
                max_tier=Tier.T0_LOCAL,
            )
            assert fix_res.status == "fix_verified_in_sandbox"
