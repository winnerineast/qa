"""Environment bootstrap and cross-agent plugin installer for TestAgent."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any, Literal

from testagent.paths import get_plugin_bundle_dir


def resolve_mcp_launch_command() -> tuple[str, list[str]]:
    """Return `(command, base_args)` prioritizing an installed `testagent` console binary."""
    exe_dir = Path(sys.executable).resolve().parent
    names = ("testagent.exe", "testagent") if sys.platform == "win32" else ("testagent",)
    for name in names:
        cand = exe_dir / name
        if cand.is_file():
            return str(cand), []
    on_path = shutil.which("testagent")
    if on_path:
        return on_path, []
    return sys.executable, ["-m", "testagent.cli"]


def _spacy_model_installed(model_name: str = "en_core_web_lg") -> bool:
    try:
        import spacy.util

        return bool(spacy.util.is_package(model_name))
    except ImportError:
        return False


def run_setup(*, with_ui: bool = False, dry_run: bool = False) -> tuple[int, str]:
    """Verify or install spaCy NLP model and optional Playwright Chromium browser."""
    lines = ["=== TestAgent Environment Setup ==="]
    commands: list[tuple[str, list[str]]] = []

    if _spacy_model_installed("en_core_web_lg"):
        lines.append("[OK] spaCy model 'en_core_web_lg' already installed")
    else:
        cmd = [sys.executable, "-m", "spacy", "download", "en_core_web_lg"]
        commands.append(("spaCy en_core_web_lg", cmd))

    if with_ui:
        if importlib.util.find_spec("playwright") is None:
            if dry_run:
                commands.append(("playwright package", [sys.executable, "-m", "pip", "install", "playwright>=1.52"]))
                commands.append(("playwright chromium", [sys.executable, "-m", "playwright", "install", "chromium"]))
            else:
                lines.append(
                    "[MISSING] playwright is not installed. Reinstall with `uv tool install \"testagent[ui] @ ...\"` "
                    "or run `pip install -e .[ui]` first."
                )
                return 1, "\n".join(lines)
        else:
            commands.append(("playwright chromium", [sys.executable, "-m", "playwright", "install", "chromium"]))

    if not commands:
        lines.append("Environment is ready.")
        return 0, "\n".join(lines)

    for label, cmd in commands:
        if dry_run:
            lines.append(f"[DRY-RUN] Would run ({label}): {' '.join(cmd)}")
            continue
        lines.append(f"[RUN] Installing {label}: {' '.join(cmd)}")
        proc = subprocess.run(cmd, check=False)
        if proc.returncode != 0:
            lines.append(f"[FAIL] {label} exited with code {proc.returncode}")
            return proc.returncode, "\n".join(lines)
        lines.append(f"[OK] Installed {label}")

    return 0, "\n".join(lines)


PluginAgent = Literal["agy", "claude", "all"]


def _sync_plugin_bundle(src_bundle: Path, dest_dir: Path, mcp_payload: dict[str, Any]) -> Path:
    """Sync packaged plugin files in-place without deleting watched root directories on Windows."""
    expected_files = {p.relative_to(src_bundle) for p in src_bundle.rglob("*") if p.is_file()} | {
        Path("mcp_config.json")
    }
    expected_dirs = {p.relative_to(src_bundle) for p in src_bundle.rglob("*") if p.is_dir()}

    if dest_dir.exists():
        for item in sorted(dest_dir.rglob("*"), key=lambda p: len(p.parts), reverse=True):
            rel = item.relative_to(dest_dir)
            if item.is_file() and rel not in expected_files:
                item.unlink()
            elif item.is_dir() and rel not in expected_dirs and not any(item.iterdir()):
                item.rmdir()

    shutil.copytree(src_bundle, dest_dir, dirs_exist_ok=True)
    mcp_file = dest_dir / "mcp_config.json"
    mcp_file.write_text(json.dumps(mcp_payload, indent=2) + "\n", encoding="utf-8")
    return mcp_file


def install_plugin(
    *,
    agent: PluginAgent = "all",
    agy_plugins_dir: Path | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Install the packaged TestAgent plugin & MCP config into Antigravity and/or Claude Code."""
    cmd, base_args = resolve_mcp_launch_command()
    mcp_args = [*base_args, "mcp"]
    results: dict[str, Any] = {"command": cmd, "mcp_args": mcp_args}

    if agent in {"agy", "all"}:
        src_bundle = get_plugin_bundle_dir()
        plugins_root = agy_plugins_dir or (Path.home() / ".gemini" / "config" / "plugins")
        dest_dir = plugins_root / "testagent"
        mcp_payload = {
            "mcpServers": {
                "testagent": {
                    "command": cmd,
                    "args": mcp_args,
                }
            }
        }
        if dry_run:
            results["agy"] = {
                "status": "dry_run",
                "source": str(src_bundle),
                "dest": str(dest_dir),
                "mcp_config": mcp_payload,
            }
        else:
            plugins_root.mkdir(parents=True, exist_ok=True)
            mcp_file = _sync_plugin_bundle(src_bundle, dest_dir, mcp_payload)
            results["agy"] = {
                "status": "ok",
                "dest": str(dest_dir),
                "mcp_config_path": str(mcp_file),
            }

    if agent in {"claude", "all"}:
        claude_bin = shutil.which("claude")
        reg_cmd = [claude_bin or "claude", "mcp", "add", "--scope", "user", "testagent", "--", cmd, *mcp_args]
        marketplace_cmd = [
            "claude plugin marketplace add https://github.ibm.com/ling-li2/TestAgent.git",
            "claude plugin install testagent",
        ]
        if dry_run:
            results["claude"] = {
                "status": "dry_run",
                "cli_found": claude_bin is not None,
                "command": reg_cmd,
                "marketplace_commands": marketplace_cmd,
            }
        elif claude_bin is None:
            results["claude"] = {
                "status": "tool_unavailable",
                "reason": "claude CLI not found on PATH",
                "manual_mcp_command": " ".join(reg_cmd),
                "marketplace_commands": marketplace_cmd,
            }
        else:
            proc = subprocess.run(reg_cmd, capture_output=True, text=True, check=False)
            results["claude"] = {
                "status": "ok" if proc.returncode == 0 else "error",
                "exit_code": proc.returncode,
                "stdout": proc.stdout.strip(),
                "stderr": proc.stderr.strip(),
                "command": reg_cmd,
                "marketplace_commands": marketplace_cmd,
            }

    return results

