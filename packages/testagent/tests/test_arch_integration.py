"""Offline integration tests for v0.9 A4 `--focus arch`, HTML/MD reports, and MCP tools."""

from __future__ import annotations

from pathlib import Path
import re
import subprocess

import pytest

from testagent import cli
from testagent.feedback.mcp_server import McpServer


def _make_arch_repo(repo: Path) -> None:
    files = {
        "pyproject.toml": "[project]\nname='arch_integ'\n",
        "pkg/a.py": "from pkg.b import fn_b\ndef fn_a():\n    return fn_b()\n",
        "pkg/b.py": "from pkg.a import fn_a\ndef fn_b():\n    return 1\n",
        "pkg/app.py": "from pkg.a import fn_a\nif __name__ == '__main__':\n    fn_a()\n",
    }
    for rel, txt in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(txt, encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Tester"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)


def test_smart_check_focus_arch_renders_reports_and_mcp_tools(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "integ_arch"
    _make_arch_repo(repo)

    rc = cli.main(["check", str(repo), "--focus", "arch", "--mode", "standard", "--fail-on", "high"])
    out = capsys.readouterr().out
    assert rc == 1
    assert "Focus: arch" in out
    assert "arch_audit" in out
    assert "arch map --target integ_arch --mermaid" in out
    assert "arch plan --target integ_arch" in out

    # Target repository must remain strictly untouched
    assert subprocess.run(
        ["git", "-C", str(repo), "status", "--porcelain"], capture_output=True, text=True, check=True
    ).stdout == ""

    m_html = re.search(r"HTML:\s+(.+report\.html)", out)
    assert m_html is not None
    html_path = Path(m_html.group(1).strip())
    md_path = html_path.with_name("report.md")
    assert html_path.is_file()
    assert md_path.is_file()

    html_txt = html_path.read_text(encoding="utf-8")
    md_txt = md_path.read_text(encoding="utf-8")
    assert "Architecture Map &amp; Entropy Scorecard" in html_txt
    assert "flowchart LR" in html_txt
    assert "Refactor Task Pool" in html_txt
    assert "## Architecture Map & Entropy Scorecard" in md_txt
    assert "### Prioritized Refactor Task Pool" in md_txt

    # Verify MCP server exposes and executes all three v0.9 architecture tools
    srv = McpServer()
    tools_resp = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
    assert tools_resp is not None
    names = {t["name"] for t in tools_resp["result"]["tools"]}
    assert {"testagent_arch_map", "testagent_arch_plan", "testagent_verify_refactor"}.issubset(names)

    map_res = srv._call_tool("testagent_arch_map", {"target": "integ_arch", "mermaid": True})
    assert map_res["metrics"]["cycle_count"] == 1
    assert "flowchart LR" in map_res["mermaid"]

    plan_res = srv._call_tool("testagent_arch_plan", {"target": "integ_arch"})
    assert plan_res["count"] >= 1
    assert any(t["rule_id"] == "arch_cycle" for t in plan_res["tasks"])

    vref_res = srv._call_tool(
        "testagent_verify_refactor",
        {"target": "integ_arch", "expect_deleted": ["pkg/b.py"], "run_tests": False},
    )
    assert vref_res["passed"] is False
    assert vref_res["deleted_verified"] is False
