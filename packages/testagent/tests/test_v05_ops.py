"""Offline tests for v0.5 Milestone V1 structural gap fixes and ops wiring."""

from __future__ import annotations

import json
from pathlib import Path
import sys

from pydantic import ValidationError
import pytest

from testagent import cli
from testagent.contracts import (
    CommandsConfig,
    Evidence,
    FeatureMap,
    Finding,
    Repro,
    TargetProfile,
    UiConfig,
    UiStateNode,
    UiTransitionEdge,
)
from testagent.feedback.mcp_server import McpServer
from testagent.sandbox import clone_local
from testagent.store import FindingsStore
from testagent.ui import save_feature_map
from testagent.ui.server import SandboxAppServer, resolve_sandbox_python_executable


def test_ui_config_navigation_timeout_and_target_venv_resolution(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        UiConfig(navigation_timeout_ms=200)
    cfg = UiConfig(navigation_timeout_ms=20000)
    assert cfg.navigation_timeout_ms == 20000

    repo = tmp_path / "repo_with_venv"
    venv_py = (
        repo / ".venv" / "Scripts" / "python.exe"
        if sys.platform == "win32"
        else repo / ".venv" / "bin" / "python"
    )
    venv_py.parent.mkdir(parents=True, exist_ok=True)
    venv_py.write_text("", encoding="utf-8")
    assert resolve_sandbox_python_executable(repo) == str(venv_py)


def test_cli_doctor_and_ui_map_subcommand(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc_missing = cli.main(["ui", "map", "--target", "no_such_map"])
    assert rc_missing == 1

    fm = FeatureMap(
        target="v1_map_demo",
        states=[
            UiStateNode(id="home", route="/", aria_signature="h1:Home"),
            UiStateNode(id="login", route="/login", aria_signature="form:Login"),
        ],
        edges=[
            UiTransitionEdge(
                id="e1", from_state="home", to_state="login", trigger="click Sign In", status="verified"
            )
        ],
    )
    save_feature_map(fm)
    capsys.readouterr()
    rc_ok = cli.main(["ui", "map", "--target", "v1_map_demo", "--mermaid"])
    assert rc_ok == 0
    out = capsys.readouterr().out
    assert "States: 2 | Edges: 1" in out
    assert "stateDiagram-v2" in out

    rc_doc = cli.main(["doctor"])
    assert rc_doc in (0, 1)
    doc_out = capsys.readouterr().out
    assert "tree_sitter_python" in doc_out
    assert "playwright/chromium" in doc_out


def test_mcp_verify_fix_launches_ui_server_when_required(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = tmp_path / "mcp_ui_repo"
    (repo / "tests").mkdir(parents=True, exist_ok=True)
    (repo / "app.py").write_text(
        "from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer\nimport sys\n"
        "class H(BaseHTTPRequestHandler):\n"
        "  def log_message(self, *a): return\n"
        "  def do_GET(self):\n"
        "    self.send_response(200); self.end_headers(); self.wfile.write(b'ok')\n"
        "ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_ui_chk.py").write_text(
        "import os, urllib.request\n"
        "def test_ui_live():\n"
        "    url = os.environ['TESTAGENT_UI_BASE_URL']\n"
        "    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))\n"
        "    with opener.open(url + '/', timeout=3.0) as r:\n"
        "        assert r.status == 200\n",
        encoding="utf-8",
    )
    import subprocess

    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)
    sha = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()

    prof = TargetProfile(
        name="mcp_ui_demo",
        repo=str(repo),
        commands=CommandsConfig(full_suite=["pytest", "-q"], targeted=["pytest", "-q"]),
        ui=UiConfig(start_cmd=[sys.executable, "app.py", "{port}"], ready_url="/"),
    )
    finding = Finding(
        fingerprint="fp_mcp_ui",
        probe="ui_user_sim",
        category="ui_defect",
        severity="high",
        title="UI verify fix check",
        path="/",
        evidence=[Evidence(kind="repro_test", detail="ui check")],
        repro=Repro(
            command=[sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "tests/test_ui_chk.py"],
            requires_ui_server=True,
        ),
        status="proven",
        sources=["ui_user_sim"],
        target_sha=sha,
    )
    with FindingsStore("mcp_ui_demo") as store:
        store.upsert_finding(finding, "r0")

    srv = McpServer(profile_loader=lambda _t: prof)
    res = srv._call_tool("testagent_verify_fix", {"target": "mcp_ui_demo", "fingerprint": "fp_mcp_ui"})
    assert res["fixed"] is True
    assert res["lifecycle"] == "verified_fixed"
