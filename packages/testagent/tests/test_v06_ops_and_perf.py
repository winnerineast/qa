"""Tests for v0.6 W1: browser pool reuse, triage CLI/MCP, corroborated CI gate, and warmup routes."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys

import pytest

from testagent import cli
from testagent.contracts import (
    CommandsConfig,
    Evidence,
    Finding,
    RunRecord,
    TargetProfile,
    UiConfig,
    UiViewportConfig,
)
from testagent.feedback import McpServer, compute_ci_gate_exit_code
from testagent.probes import ProbeContext, UiSmokeProbe, make_fingerprint
from testagent.store import FindingsStore
from testagent.ui import BrowserSession, SandboxAppServer, UiToolUnavailable, check_playwright_available

_COLD_SERVER_PY = """
import http.server
import sys
import time

WARMED = False

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass
    def do_GET(self):
        global WARMED
        if self.path == "/warm":
            time.sleep(0.1)
            WARMED = True
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<!doctype html><html><body>warm</body></html>")
            return
        if self.path == "/slow":
            if not WARMED:
                time.sleep(2.5)
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<!doctype html><html><body><h1>Ready</h1><a href='/ok'>ok</a></body></html>")
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(b"<!doctype html><html><body><a href='/slow'>slow</a></body></html>")

http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
"""


def test_triage_cli_mcp_and_corroborated_ci_gate(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = tmp_path / "tri_repo"
    repo.mkdir()
    prof = TargetProfile(
        name="v06_triage",
        repo=str(repo),
        commands=CommandsConfig(full_suite=["pytest", "-q"], targeted=["pytest", "-q"]),
    )
    f_corr = Finding(
        fingerprint=make_fingerprint("llm_review", "logic_bug", "src/a.py", "fn"),
        probe="llm_review",
        category="bug",
        severity="high",
        title="Corroborated null deref",
        path="src/a.py",
        line_start=10,
        line_end=12,
        evidence=[Evidence(kind="model_opinion", detail="agreed", endpoint_id="m1")],
        status="corroborated",
        sources=["model:m1", "model:m2"],
        target_sha="abc123",
    )
    f_unconf = f_corr.model_copy(
        update={
            "fingerprint": make_fingerprint("llm_review", "style", "src/b.py", "g"),
            "status": "unconfirmed",
        }
    )

    with FindingsStore(prof.name) as store:
        store.start_run(RunRecord(run_id="r1", target=prof.name, target_sha="abc123"))
        store.upsert_finding(f_corr, "r1")
        store.upsert_finding(f_unconf, "r1")

        # Corroborated high finding MUST fail gate under fail_on="high"; unconfirmed alone must pass.
        assert compute_ci_gate_exit_code([f_unconf], store, fail_on="low") == 0
        assert compute_ci_gate_exit_code([f_corr], store, fail_on="high") == 1

    monkeypatch.setattr(cli, "load_target_profile", lambda _t: prof)
    rc = cli.main(
        [
            "triage",
            "--target",
            prof.name,
            "--fingerprint",
            f_corr.fingerprint,
            "--lifecycle",
            "wont_fix",
            "--reason",
            "accepted legacy risk",
        ]
    )
    out = capsys.readouterr().out
    assert rc == 0
    assert "wont_fix" in out

    with FindingsStore(prof.name) as store:
        assert compute_ci_gate_exit_code([f_corr], store, fail_on="high") == 0

    srv = McpServer(profile_loader=lambda _t: prof)
    mcp_res = srv._call_tool(
        "testagent_set_lifecycle",
        {
            "target": prof.name,
            "fingerprint": f_corr.fingerprint,
            "lifecycle": "reported",
            "reason": "reopened by review",
        },
    )
    assert mcp_res["lifecycle"] == "reported"
    with FindingsStore(prof.name) as store:
        assert compute_ci_gate_exit_code([f_corr], store, fail_on="high") == 1


@pytest.mark.ui
def test_warmup_routes_and_shared_browser_context_isolation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ok, reason = check_playwright_available()
    if not ok:
        pytest.skip(f"Playwright browser unavailable: {reason}")

    repo = tmp_path / "warm_repo"
    sb = tmp_path / "warm_sb"
    for d in (repo, sb):
        d.mkdir(parents=True, exist_ok=True)
        (d / "server.py").write_text(_COLD_SERVER_PY, encoding="utf-8")

    # 1. Warmup routes eliminate cold-start timeout on /slow.
    prof = TargetProfile(
        name="v06_warm",
        repo=str(repo),
        commands=CommandsConfig(full_suite=["pytest", "-q"], targeted=["pytest", "-q"]),
        ui=UiConfig(
            start_cmd=[sys.executable, "server.py", "{port}"],
            ready_url="/",
            navigation_timeout_ms=1000,
            warmup_routes=["/warm"],
            routes=["/slow"],
            viewports=[UiViewportConfig(name="desktop", width=1024, height=700)],
        ),
    )
    with FindingsStore("v06_warm") as store:
        out = UiSmokeProbe().run(
            ProbeContext(profile=prof, exec_dir=sb, target_sha="warmsha", run_id="r_warm", store=store)
        )
        assert out.status == "ok"
        assert "ui_navigation_timeout" not in {f.rule_id for f in out.findings}

        # 2. Shared browser reuses the underlying browser process across sessions while isolating cookies.
        with SandboxAppServer(prof, sb) as base_url:
            with BrowserSession(base_url) as bs1:
                with bs1.open_page() as mp1:
                    mp1.page.goto(f"{base_url}/", wait_until="domcontentloaded")
                    mp1.page.evaluate("document.cookie = 'ta_iso=one; path=/'")
                    assert "ta_iso=one" in mp1.page.evaluate("document.cookie")
                b1 = bs1._browser
            with BrowserSession(base_url) as bs2:
                assert bs2._browser is b1
                with bs2.open_page() as mp2:
                    mp2.page.goto(f"{base_url}/", wait_until="domcontentloaded")
                    assert "ta_iso=one" not in mp2.page.evaluate("document.cookie")

    # 3. Missing playwright package still raises UiToolUnavailable even with TESTAGENT_REUSE_BROWSER=1.
    orig_find_spec = importlib.util.find_spec
    monkeypatch.setattr(
        importlib.util,
        "find_spec",
        lambda name, package=None: None if name == "playwright" else orig_find_spec(name, package),
    )
    with pytest.raises(UiToolUnavailable):
        with BrowserSession("http://127.0.0.1:8000"):
            pass
