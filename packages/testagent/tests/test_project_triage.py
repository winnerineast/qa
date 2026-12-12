"""Offline tests for v1.3 P0 orthogonal project intake triage (`testagent plan` and `testagent_plan_check`)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from testagent import cli
from testagent.feedback.mcp_server import McpServer
from testagent.smart import run_project_plan
from testagent.targets.triage import get_triage_profile_path, load_triage_profile, parse_trait_overrides


def _init_git_repo(repo: Path, files: dict[str, str]) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    for rel, txt in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(txt, encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Tester"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)


def _git_dirty(repo: Path) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), "status", "--porcelain"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


def test_parse_trait_overrides_fail_closed() -> None:
    add_t, rem_t = parse_trait_overrides("+bench, -ui")
    assert add_t == ["bench"]
    assert rem_t == ["ui"]

    with pytest.raises(ValueError, match="Unknown project trait"):
        parse_trait_overrides("+bogus")

    with pytest.raises(ValueError, match="must start with '\\+' or '-'"):
        parse_trait_overrides("bench")


def test_project_triage_prototype_and_confirmed_policy_gate(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "tiny_script"
    _init_git_repo(
        repo,
        {
            "pyproject.toml": "[project]\nname='tiny_script'\n",
            "app.py": "def add(a: int, b: int) -> int:\n    return a + b\n",
        },
    )

    # Draft plan before confirmation marks unconfirmed_default and writes only under TESTAGENT_HOME.
    assert cli.main(["plan", str(repo), "--json"]) == 0
    draft = json.loads(capsys.readouterr().out)
    assert draft["triage"]["rigor"] == "prototype"
    assert draft["triage"]["traits"] == ["code"]
    assert draft["triage"]["triage_status"] == "unconfirmed_default"
    assert draft["triage"]["confirmed"] is False
    assert get_triage_profile_path("tiny_script").is_file()
    assert _git_dirty(repo) == ""

    # Confirm prototype profile and verify check --dry-run skips arch_audit explicitly.
    assert cli.main(["plan", str(repo), "--confirm"]) == 0
    card = capsys.readouterr().out
    assert "TestAgent Step-1 Triage Card" in card
    assert "rigor=prototype" in card
    assert "Status:        confirmed" in card

    assert cli.main(["check", str(repo), "--mode", "quick", "--dry-run"]) == 0
    dry_out = capsys.readouterr().out
    assert "Triage:  rigor=prototype | traits=[+code] | status=confirmed" in dry_out
    assert "skipped_by_policy: arch_audit disabled for rigor=prototype without +arch_fr" in dry_out
    assert "arch_audit" not in next(ln for ln in dry_out.splitlines() if ln.startswith("Probes:"))

    # Explicit `--focus arch` still overrides cleanly when requested.
    assert cli.main(["check", str(repo), "--focus", "arch", "--dry-run"]) == 0
    arch_dry = capsys.readouterr().out
    assert "arch_audit" in next(ln for ln in arch_dry.splitlines() if ln.startswith("Probes:"))
    assert _git_dirty(repo) == ""


def test_project_triage_hybrid_repo_and_overrides_with_mcp(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "hybrid_rag_web"
    _init_git_repo(
        repo,
        {
            "pyproject.toml": "[project]\nname='hybrid_rag_web'\ndependencies=['fastapi','uvicorn']\n",
            ".github/workflows/ci.yml": "name: ci\n",
            "testagent.arch.toml": "enabled = true\nmax_cycles = 0\n",
            "web/index.html": "<html><body><h1>App</h1></body></html>\n",
            "web/login.py": "def login():\n    return {'ok': True}\n",
            "rag/retriever.py": "def retrieve(q: str):\n    return []\n",
            "bench/qa.bench.toml": "name = 'qa'\n",
            "bench/cases.jsonl": '{"id":"c1"}\n',
            "tests/test_app.py": "def test_ok():\n    assert True\n",
        },
    )

    assert cli.main(["plan", str(repo), "--json"]) == 0
    hybrid = json.loads(capsys.readouterr().out)
    assert hybrid["triage"]["rigor"] == "production"
    assert hybrid["triage"]["traits"] == ["code", "ui", "rbac", "arch_fr", "bench"]
    assert hybrid["escalation_triggers"]

    # Override rigor + traits through MCP `testagent_plan_check` cleanly.
    srv = McpServer(plan_runner=run_project_plan)
    tools = {t["name"] for t in srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})["result"]["tools"]}
    assert "testagent_plan_check" in tools

    resp = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "testagent_plan_check",
                "arguments": {
                    "repo_or_target": str(repo),
                    "rigor": "high_risk",
                    "traits": "+bench,-ui",
                    "confirm": True,
                },
            },
        }
    )
    assert resp is not None and not resp["result"]["isError"]
    mcp_payload = json.loads(resp["result"]["content"][0]["text"])
    assert mcp_payload["triage"]["rigor"] == "high_risk"
    assert mcp_payload["triage"]["traits"] == ["code", "rbac", "arch_fr", "bench"]
    assert mcp_payload["triage"]["confirmed"] is True
    assert "comprehension_brief" in " ".join(mcp_payload["escalation_triggers"])

    persisted = load_triage_profile("hybrid_rag_web")
    assert persisted is not None and persisted.rigor == "high_risk" and "ui" not in persisted.traits
    assert _git_dirty(repo) == ""
