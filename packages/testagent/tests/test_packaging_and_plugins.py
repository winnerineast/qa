"""Offline tests for v1.0 packaging defaults, setup command, and cross-agent plugin bundle."""

from __future__ import annotations

import json
from pathlib import Path
import tomllib

import pytest

from testagent import cli
from testagent.feedback.mcp_server import McpServer
from testagent.install import install_plugin
from testagent.paths import (
    get_default_matrix_path,
    get_default_models_example_path,
    get_plugin_bundle_dir,
    get_repo_root,
)
from testagent.smart import run_smart_check


def test_packaged_defaults_and_pyproject_metadata(capsys: pytest.CaptureFixture[str]) -> None:
    matrix_path = get_default_matrix_path()
    models_path = get_default_models_example_path()
    assert matrix_path.is_file()
    assert models_path.is_file()
    assert "data" in matrix_path.parts
    assert "data" in models_path.parts

    pyproj = tomllib.loads((get_repo_root() / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproj["build-system"]["build-backend"] == "setuptools.build_meta"
    assert pyproj["project"]["scripts"]["testagent"] == "testagent.cli:main"
    assert "ui" in pyproj["project"]["optional-dependencies"]

    rc = cli.main(["setup", "--with-ui", "--dry-run"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "=== TestAgent Environment Setup ===" in out


def test_install_plugin_agy_and_claude_manifests(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    bundle = get_plugin_bundle_dir()
    assert bundle.is_dir()

    # Validate Claude Code plugin + marketplace + .mcp.json at repo root
    repo = get_repo_root()
    c_plugin = json.loads((repo / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    c_market = json.loads((repo / ".claude-plugin" / "marketplace.json").read_text(encoding="utf-8"))
    c_mcp = json.loads((repo / ".mcp.json").read_text(encoding="utf-8"))
    assert c_plugin["name"] == "testagent"
    assert (repo / c_plugin["skills"]).is_dir()
    assert c_market["plugins"][0]["name"] == "testagent"
    assert "testagent" in c_mcp["mcpServers"]

    # Install Antigravity bundle cleanly into temp plugins dir via CLI
    agy_root = tmp_path / "agy_plugins"
    rc = cli.main(["install-plugin", "--agent", "agy", "--agy-dir", str(agy_root)])
    cli_out = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert cli_out["agy"]["status"] == "ok"

    dest = agy_root / "testagent"
    pjson = json.loads((dest / "plugin.json").read_text(encoding="utf-8"))
    allowed_keys = {
        "name",
        "displayName",
        "version",
        "description",
        "author",
        "homepage",
        "repository",
        "logo",
        "suggestedPrompts",
        "disabled",
    }
    assert set(pjson.keys()).issubset(allowed_keys)
    assert (dest / pjson["logo"]).is_file()

    mcp_cfg = json.loads((dest / "mcp_config.json").read_text(encoding="utf-8"))
    assert "testagent" in mcp_cfg["mcpServers"]
    assert mcp_cfg["mcpServers"]["testagent"]["args"][-1] == "mcp"

    skill_txt = (dest / "skills" / "testagent" / "SKILL.md").read_text(encoding="utf-8")
    assert skill_txt.startswith("---\nname: testagent\n")
    rules_txt = (dest / "rules" / "AGENTS.md").read_text(encoding="utf-8")
    assert not rules_txt.lstrip().startswith("---")

    # Claude dry-run produces command without side effects
    claude_dry = install_plugin(agent="claude", dry_run=True)
    assert claude_dry["claude"]["status"] == "dry_run"
    assert "mcp" in claude_dry["claude"]["command"]


def test_mcp_testagent_check_tool_dispatch(tmp_path: Path) -> None:
    import subprocess

    repo = tmp_path / "mcp_chk_repo"
    (repo / "pkg").mkdir(parents=True)
    (repo / "pkg" / "mod.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@e.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)

    srv = McpServer(check_runner=run_smart_check)
    resp = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "testagent_check",
                "arguments": {"repo_or_target": str(repo), "mode": "standard", "focus": "arch"},
            },
        }
    )
    assert resp is not None and "result" in resp
    payload = json.loads(resp["result"]["content"][0]["text"])
    assert payload["exit_code"] == 0
    assert payload["focus"] == "arch"
    assert "arch_audit" in payload["summary"]


def test_mcp_full_audit_and_arch_init_rules(tmp_path: Path) -> None:
    import subprocess
    import tomllib

    from testagent.contracts import ArchConfig

    repo = tmp_path / "full_audit_repo"
    (repo / "base").mkdir(parents=True)
    (repo / "app").mkdir(parents=True)
    (repo / "base" / "core.py").write_text("X = 42\n", encoding="utf-8")
    (repo / "app" / "main.py").write_text("from base.core import X\nY = X\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@e.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)

    srv = McpServer(check_runner=run_smart_check)
    resp = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "testagent_full_audit",
                "arguments": {"repo_or_target": str(repo), "mode": "standard"},
            },
        }
    )
    assert resp is not None and not resp["result"]["isError"]
    payload = json.loads(resp["result"]["content"][0]["text"])
    assert payload["exit_code"] == 0
    assert payload["focus"] == "all"
    assert payload["latest_run"] is not None
    assert payload["arch_map"] is not None and "mermaid" in payload["arch_map"]
    assert payload["arch_governance"]["has_fr_matrix"] is False
    starter_toml = payload["arch_governance"]["starter_arch_toml"]
    assert "[[functional_requirements]]" in starter_toml
    ArchConfig.model_validate(tomllib.loads(starter_toml))

    init_resp = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "testagent_arch_init_rules",
                "arguments": {"target": payload["target"], "with_fr": True},
            },
        }
    )
    assert init_resp is not None and not init_resp["result"]["isError"]
    init_payload = json.loads(init_resp["result"]["content"][0]["text"])
    assert init_payload["rules_file_exists"] is False
    assert init_payload["fr_count"] >= 2
    assert "[[functional_requirements]]" in init_payload["toml"]
    ArchConfig.model_validate(tomllib.loads(init_payload["toml"]))

    git_stat = subprocess.run(["git", "-C", str(repo), "status", "--porcelain"], check=True, capture_output=True, text=True)
    assert git_stat.stdout.strip() == ""


def test_install_plugin_in_place_sync_preserves_root_and_cleans_stale_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import shutil

    agy_root = tmp_path / "agy_plugins"
    stale_dir = agy_root / "testagent" / "obsolete_dir"
    stale_dir.mkdir(parents=True)
    stale_file = stale_dir / "old_stale.txt"
    stale_file.write_text("stale", encoding="utf-8")

    def _forbid_rmtree(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("shutil.rmtree must not be called on watched plugin root")

    monkeypatch.setattr(shutil, "rmtree", _forbid_rmtree)
    res = install_plugin(agent="agy", agy_plugins_dir=agy_root)
    assert res["agy"]["status"] == "ok"
    assert not stale_file.exists()
    assert not stale_dir.exists()

    dest = agy_root / "testagent"
    pjson = json.loads((dest / "plugin.json").read_text(encoding="utf-8"))
    assert pjson["version"] == "1.4.0"
    skill_txt = (dest / "skills" / "testagent" / "SKILL.md").read_text(encoding="utf-8")
    assert "testagent_full_audit" in skill_txt and "FR-DP" in skill_txt
    assert (dest / "mcp_config.json").is_file()


def test_mcp_server_suite_profile_restricts_to_nine_lab_tools() -> None:
    standalone_srv = McpServer()
    standalone_list = standalone_srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert standalone_list is not None
    assert len(standalone_list["result"]["tools"]) == 17

    suite_srv = McpServer(profile="suite")
    suite_list = suite_srv.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert suite_list is not None
    suite_names = {t["name"] for t in suite_list["result"]["tools"]}
    assert len(suite_names) == 9
    assert "testagent_check" in suite_names
    assert "testagent_bench_compare" in suite_names
    assert "testagent_process_advisor" not in suite_names
    assert "testagent_comprehension_brief" not in suite_names

    denied = suite_srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "testagent_process_advisor", "arguments": {"target": "demo"}},
        }
    )
    assert denied is not None
    assert denied["result"]["isError"] is True
    assert "disabled in profile 'suite'" in denied["result"]["content"][0]["text"]

    with pytest.raises(ValueError, match="Unknown MCP profile"):
        McpServer(profile="invalid")
