"""Offline tests for v0.4 Milestone U5 UiUserSimProbe, replay compiler, and UI FixLoop."""

from __future__ import annotations

import difflib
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
from testagent.feedback import run_fix_loop
from testagent.gateway.budget import BudgetTracker
from testagent.gateway.router import TieredRouter
from testagent.paths import get_target_dir
from testagent.privacy import EgressAuditor, EgressGuard, FilterPipeline, PermissionMatrix, Rehydrator, TokenVault
from testagent.probes import PROBE_REGISTRY, ProbeContext, UiUserSimProbe
from testagent.sandbox import ExecSandbox
from testagent.store import FindingsStore
from testagent.ui import check_playwright_available

_CHECKOUT_APP_PY = '''from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import sys
from urllib.parse import parse_qs

CONFIRM_MSG = "Total: NaN"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return
    def _html(self, body: str) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))
    def do_GET(self):
        self._html("""<!doctype html><html><head><title>Checkout</title></head><body>
<h1>Welcome Dashboard</h1>
<form method="post" action="/checkout">
  <label for="email">Email</label>
  <input id="email" name="email" type="email" required />
  <button id="submitBtn" type="submit">Submit Order</button>
</form></body></html>""")
    def do_POST(self):
        ln = int(self.headers.get("Content-Length") or "0")
        _ = parse_qs(self.rfile.read(ln).decode("utf-8", errors="replace"))
        self._html(f"""<!doctype html><html><head><title>Result</title></head><body>
<h1>{CONFIRM_MSG}</h1>
<a href="/">Back</a>
</body></html>""")

if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
'''


class _PromptDrivenUiDriver:
    driver_name = "mock"

    def __init__(self, *, scenario: str) -> None:
        self.scenario = scenario
        self.prompts: list[str] = []

    def invoke(self, endpoint: ModelEndpoint, task: ModelTask, api_key: str | None = None) -> ModelResult:
        self.prompts.append(task.prompt)
        if endpoint.roles == ["coder"] or task.role == "coder":
            fixed = _CHECKOUT_APP_PY.replace('CONFIRM_MSG = "Total: NaN"', 'CONFIRM_MSG = "Order Confirmed"')
            diff = "".join(
                difflib.unified_diff(
                    _CHECKOUT_APP_PY.splitlines(keepends=True),
                    fixed.splitlines(keepends=True),
                    fromfile="a/app.py",
                    tofile="b/app.py",
                    n=2,
                )
            )
            return ModelResult(
                text=json.dumps({"diff": diff, "explanation": "Render Order Confirmed after checkout"}),
                endpoint_id=endpoint.id,
                tier=endpoint.tier,
                model=endpoint.model or "mock",
            )

        if self.scenario == "refuted":
            return ModelResult(
                text=json.dumps(
                    {
                        "action": "report_issue",
                        "expected_text": "Welcome Dashboard",
                        "title": "Claimed missing heading",
                        "explanation": "Hallucinated claim",
                    }
                ),
                endpoint_id=endpoint.id,
                tier=endpoint.tier,
                model=endpoint.model or "mock",
            )

        # Scenario: "proven_and_fix": 1) fill email ref, 2) click Submit Order ref, 3) report_issue
        step_num = len(self.prompts)
        if step_num == 1:
            m = re.search(r"\[ref=(e\d+)\]\s+textbox", task.prompt)
            ref = m.group(1) if m else "e1"
            reply = {"action": "fill", "ref": ref, "value": "qa.user@example.test", "explanation": "enter valid email"}
        elif step_num == 2:
            m = re.search(r'\[ref=(e\d+)\]\s+button\s+"Submit Order"', task.prompt)
            ref = m.group(1) if m else "e2"
            reply = {"action": "click", "ref": ref, "explanation": "submit order"}
        else:
            reply = {
                "action": "report_issue",
                "expected_text": "Order Confirmed",
                "title": "Checkout renders Total: NaN instead of Order Confirmed",
                "explanation": "Form submit returned NaN instead of confirmation",
            }
        return ModelResult(
            text=json.dumps(reply),
            endpoint_id=endpoint.id,
            tier=endpoint.tier,
            model=endpoint.model or "mock",
        )


def _init_ui_git_repo(tmp_path: Path) -> tuple[Path, str]:
    repo = tmp_path / "ui_repo"
    (repo / "tests").mkdir(parents=True, exist_ok=True)
    (repo / "tests" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "app.py").write_text(_CHECKOUT_APP_PY, encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init buggy checkout ui"], check=True, capture_output=True)
    sha = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()
    return repo, sha


def test_ui_user_sim_refutes_hallucination_proves_real_bug_and_closes_fix_loop(tmp_path: Path) -> None:
    assert "ui_user_sim" in PROBE_REGISTRY
    ok, reason = check_playwright_available()
    if not ok:
        pytest.skip(f"Playwright browser unavailable in environment: {reason}")

    repo, sha = _init_ui_git_repo(tmp_path)
    prof = TargetProfile(
        name="u5_checkout",
        repo=str(repo),
        commands=CommandsConfig(full_suite=["pytest", "-q"], targeted=["pytest", "-q"]),
        ui=UiConfig(
            start_cmd=[sys.executable, "app.py", "{port}"],
            ready_url="/",
            routes=["/"],
            viewports=[UiViewportConfig(name="desktop", width=1280, height=720)],
            personas=[
                UiPersonaConfig(
                    id="checkout_buyer",
                    role="buyer",
                    goal="Submit checkout form and confirm order",
                    start_route="/",
                    max_steps=5,
                )
            ],
        ),
    )
    ep_exp = ModelEndpoint(
        id="exp-t0", tier=Tier.T0_LOCAL, driver="mock", model="m1", roles=["explore"], family="local", enabled=True
    )
    ep_coder = ModelEndpoint(
        id="coder-t0", tier=Tier.T0_LOCAL, driver="mock", model="m2", roles=["coder"], family="local", enabled=True
    )
    matrix = PermissionMatrix.load()

    with FindingsStore("u5_checkout") as store, TokenVault("u5_checkout", db_path=tmp_path / "vu5.db", salt=b"u" * 32) as vault:
        pipe = FilterPipeline(matrix=matrix, vault=vault, profile=prof)
        with ExecSandbox(prof, sha) as sb:
            guard = EgressGuard(
                pipeline=pipe,
                auditor=EgressAuditor(matrix=matrix),
                file_reader=lambda rel: (sb / rel).read_text(encoding="utf-8"),
                ledger=store,
                run_id="r_u5",
            )

            # 1) Refuted hallucination: replay passes -> proven == 0, refuted == 1
            out_ref = UiUserSimProbe().run(
                ProbeContext(
                    profile=prof,
                    exec_dir=sb,
                    target_sha=sha,
                    run_id="r_u5_ref",
                    store=store,
                    router=TieredRouter(
                        endpoints=[ep_exp],
                        drivers={"mock": _PromptDrivenUiDriver(scenario="refuted")},
                        guard=guard,
                        budget=BudgetTracker(BudgetConfig()),
                    ),
                    rehydrator=Rehydrator(vault),
                    max_tier=Tier.T0_LOCAL,
                )
            )
            assert out_ref.status == "ok"
            assert out_ref.summary["proven"] == 0
            assert out_ref.summary["refuted"] == 1

            # 2) Proven real UI workflow defect -> FixLoop reboots sandbox server and verifies fix
            driver_fix = _PromptDrivenUiDriver(scenario="proven_and_fix")
            out_real = UiUserSimProbe().run(
                ProbeContext(
                    profile=prof,
                    exec_dir=sb,
                    target_sha=sha,
                    run_id="r_u5_real",
                    store=store,
                    router=TieredRouter(
                        endpoints=[ep_exp],
                        drivers={"mock": driver_fix},
                        guard=guard,
                        budget=BudgetTracker(BudgetConfig()),
                    ),
                    rehydrator=Rehydrator(vault),
                    max_tier=Tier.T0_LOCAL,
                )
            )
            assert out_real.status == "ok"
            assert out_real.summary["proven"] == 1
            finding = out_real.findings[0]
            assert finding.repro is not None
            assert finding.repro.requires_ui_server is True
            assert finding.repro.ui_trace_path and Path(finding.repro.ui_trace_path).is_file()

            store.upsert_finding(finding, "r_u5_real")
            fix_res = run_fix_loop(
                finding,
                profile=prof,
                exec_dir=sb,
                output_dir=get_target_dir("u5_checkout") / "runs" / "fix_u5",
                router=TieredRouter(
                    endpoints=[ep_coder],
                    drivers={"mock": driver_fix},
                    guard=guard,
                    budget=BudgetTracker(BudgetConfig()),
                ),
                rehydrator=Rehydrator(vault),
                store=store,
                run_id="r_u5_fix",
                max_tier=Tier.T0_LOCAL,
            )
            assert fix_res.status == "fix_verified_in_sandbox"
            assert fix_res.patch_path and Path(fix_res.patch_path).is_file()
