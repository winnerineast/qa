"""Cross-package contract validation and structural boundary guard tests for QA."""

from __future__ import annotations

import ast
import hashlib
import json
import math
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
CONTRACTS_DIR = REPO_ROOT / "contracts"
FIXTURES_DIR = CONTRACTS_DIR / "fixtures"
RELMAN_DIR = REPO_ROOT / "packages" / "relman"
TESTAGENT_DIR = REPO_ROOT / "packages" / "testagent"

SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
HEX_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")


def _load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _canonical_normalize(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, float) and math.isfinite(value) and value.is_integer():
        return int(value)
    if isinstance(value, dict):
        return {str(k): _canonical_normalize(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_canonical_normalize(v) for v in value]
    return value


def _compute_receipt_sha256(payload: dict) -> str:
    body = _canonical_normalize({k: v for k, v in payload.items() if k != "receipt_sha256"})
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _validate_proof_receipt(payload: dict, schema: dict) -> None:
    if payload.get("schema_version") != schema["properties"]["schema_version"]["const"]:
        raise ValueError(f"unsupported schema_version: {payload.get('schema_version')!r}")

    required = set(schema["required"])
    missing = required - set(payload.keys())
    if missing:
        raise ValueError(f"missing required fields: {sorted(missing)}")

    extra = set(payload.keys()) - set(schema["properties"].keys())
    if extra:
        raise ValueError(f"unexpected top-level fields: {sorted(extra)}")

    if payload["producer"]["name"] != "testagent":
        raise ValueError("producer.name must be 'testagent'")

    if not HEX_SHA_RE.match(payload["target"]["head_sha"]):
        raise ValueError("invalid target.head_sha")

    rigor_enum = set(schema["properties"]["triage"]["properties"]["rigor"]["enum"])
    if payload["triage"]["rigor"] not in rigor_enum:
        raise ValueError("invalid triage.rigor")

    level_enum = set(schema["properties"]["overall_level"]["enum"])
    if payload["overall_level"] not in level_enum:
        raise ValueError("invalid overall_level")

    verdict_enum = set(schema["properties"]["overall_verdict"]["enum"])
    if payload["overall_verdict"] not in verdict_enum:
        raise ValueError("invalid overall_verdict")

    if not SHA256_RE.match(payload["receipt_sha256"]):
        raise ValueError("invalid receipt_sha256")

    for label, digest in payload["artifact_hashes"].items():
        if not SHA256_RE.match(digest):
            raise ValueError(f"invalid artifact hash for {label}")

    if "telemetry" in payload:
        tel = payload["telemetry"]
        if not isinstance(tel, dict):
            raise ValueError("telemetry must be an object")
        allowed_tel = set(schema["properties"]["telemetry"]["properties"].keys())
        if not set(tel.keys()).issubset(allowed_tel):
            raise ValueError(f"unexpected telemetry fields: {sorted(set(tel.keys()) - allowed_tel)}")
        for int_key in ("dead_end_count", "broken_invariants", "cross_model_drift_count", "standing_rules_active"):
            if int_key in tel and (not isinstance(tel[int_key], int) or isinstance(tel[int_key], bool) or tel[int_key] < 0):
                raise ValueError(f"invalid telemetry.{int_key}")
        if "top_failure_taxonomy" in tel and not isinstance(tel["top_failure_taxonomy"], str):
            raise ValueError("invalid telemetry.top_failure_taxonomy")

    expected_sha = _compute_receipt_sha256(payload)
    if payload["receipt_sha256"] != expected_sha:
        raise ValueError(f"receipt_sha256 mismatch: {payload['receipt_sha256']} != {expected_sha}")


def _validate_gateway_ask_message(payload: dict, schema: dict) -> None:
    if payload.get("schema_version") != "gateway-ask.v1":
        raise ValueError(f"unsupported gateway-ask schema_version: {payload.get('schema_version')!r}")

    tiers = set(schema["$defs"]["tier"]["enum"])
    if "context_files" in payload:
        req_def = schema["$defs"]["request"]
        missing = set(req_def["required"]) - set(payload.keys())
        if missing:
            raise ValueError(f"missing request fields: {sorted(missing)}")
        if payload["min_tier"] not in tiers or payload["max_tier"] not in tiers:
            raise ValueError("invalid tier")
        if payload["role"] not in set(req_def["properties"]["role"]["enum"]):
            raise ValueError("invalid role")
    else:
        resp_def = schema["$defs"]["response"]
        missing = set(resp_def["required"]) - set(payload.keys())
        if missing:
            raise ValueError(f"missing response fields: {sorted(missing)}")
        if payload["status"] not in set(resp_def["properties"]["status"]["enum"]):
            raise ValueError("invalid response status")
        if payload["served_tier"] not in tiers:
            raise ValueError("invalid served_tier")


def test_contract_schemas_and_golden_fixtures() -> None:
    proof_schema = _load_json(CONTRACTS_DIR / "proof-receipt.v1.schema.json")
    gateway_schema = _load_json(CONTRACTS_DIR / "gateway-ask.v1.schema.json")

    assert proof_schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert gateway_schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"

    valid_receipt = _load_json(FIXTURES_DIR / "proof_receipt_valid.json")
    _validate_proof_receipt(valid_receipt, proof_schema)

    invalid_receipt = _load_json(FIXTURES_DIR / "proof_receipt_invalid_version.json")
    with pytest.raises(ValueError, match="unsupported schema_version"):
        _validate_proof_receipt(invalid_receipt, proof_schema)

    gw_req = _load_json(FIXTURES_DIR / "gateway_ask_request_valid.json")
    gw_resp = _load_json(FIXTURES_DIR / "gateway_ask_response_valid.json")
    _validate_gateway_ask_message(gw_req, gateway_schema)
    _validate_gateway_ask_message(gw_resp, gateway_schema)


def test_boundary_guard_1_relman_minimal_go_dependencies() -> None:
    go_mod = (RELMAN_DIR / "go.mod").read_text(encoding="utf-8")
    direct_requires: list[str] = []
    in_require_block = False
    for raw_line in go_mod.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("//"):
            continue
        if line.startswith("require ("):
            in_require_block = True
            continue
        if in_require_block:
            if line == ")":
                in_require_block = False
                continue
            if "// indirect" not in raw_line:
                direct_requires.append(line.split()[0])
        elif line.startswith("require ") and "// indirect" not in raw_line:
            direct_requires.append(line.split()[1])

    assert len(direct_requires) <= 3, f"relman direct dependencies grew beyond ceiling: {direct_requires}"
    assert "modernc.org/sqlite" in direct_requires
    assert not any("mattn/go-sqlite3" in dep for dep in direct_requires), "CGO sqlite is forbidden"


def test_boundary_guard_2_testagent_leaf_independence() -> None:
    py_root = TESTAGENT_DIR / "testagent"
    for py_file in py_root.rglob("*.py"):
        src = py_file.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert "relman" not in alias.name.lower(), f"{py_file} imports {alias.name}"
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                assert "relman" not in mod.lower(), f"{py_file} imports from {mod}"
        assert "relman" not in src.lower(), f"{py_file} must not reference relman"


def test_boundary_guard_3_relman_standalone_purity() -> None:
    for scan_dir in (RELMAN_DIR / "internal", RELMAN_DIR / "cmd"):
        for path in scan_dir.rglob("*"):
            if not path.is_file():
                continue
            if "testdata" in path.parts:
                continue
            assert path.suffix != ".py", f"Python file {path} must not live inside relman Go sources"
            if path.suffix == ".go" and not path.name.endswith("_test.go"):
                text = path.read_text(encoding="utf-8")
                assert "packages/testagent" not in text, f"{path} must not hard-couple to packages/testagent"


def test_boundary_guard_4_marketplace_and_qa_suite_plugin_integrity() -> None:
    marketplace = _load_json(REPO_ROOT / ".claude-plugin" / "marketplace.json")
    plugins = {p["name"]: p for p in marketplace["plugins"]}
    assert set(plugins.keys()) == {"qa-suite", "relman", "testagent"}

    for name, entry in plugins.items():
        source_dir = (REPO_ROOT / entry["source"]).resolve()
        assert source_dir.is_dir(), f"marketplace plugin {name} source missing: {source_dir}"
        assert (source_dir / ".claude-plugin" / "plugin.json").is_file()

    qa_agy = REPO_ROOT / "plugins" / "qa-suite" / "antigravity"
    agy_manifest = _load_json(qa_agy / "plugin.json")
    assert agy_manifest["name"] == "qa-suite"
    assert (qa_agy / agy_manifest["logo"]).is_file()

    agy_mcp = _load_json(qa_agy / "mcp_config.json")
    assert set(agy_mcp["mcpServers"].keys()) == {"testagent", "relman"}

    agy_rules = (qa_agy / "rules" / "AGENTS.md").read_text(encoding="utf-8")
    assert not agy_rules.lstrip().startswith("---"), "Antigravity rules/AGENTS.md must not have YAML frontmatter"
    assert "Cross-Engine Routing Table" in agy_rules

    assert (qa_agy / "skills" / "qa" / "SKILL.md").is_file()

    qa_cc = REPO_ROOT / "plugins" / "qa-suite" / "claude-code"
    cc_manifest = _load_json(qa_cc / ".claude-plugin" / "plugin.json")
    assert cc_manifest["name"] == "qa-suite"
    assert (qa_cc / cc_manifest["skills"] / "qa" / "SKILL.md").is_file()
    cc_mcp = _load_json(qa_cc / cc_manifest["mcpServers"])
    assert set(cc_mcp["mcpServers"].keys()) == {"testagent", "relman"}


def test_boundary_guard_5_no_duplicate_research_pdfs() -> None:
    relman_pdfs = list((RELMAN_DIR / "docs" / "research").rglob("*.pdf"))
    testagent_pdfs = list((TESTAGENT_DIR / "docs" / "papers").rglob("*.pdf"))
    assert relman_pdfs == [], f"PDFs must live in root docs/research/: {relman_pdfs}"
    assert testagent_pdfs == [], f"PDFs must live in root docs/research/: {testagent_pdfs}"

    root_pdfs = list((REPO_ROOT / "docs" / "research").glob("*.pdf"))
    assert len(root_pdfs) == 6
    assert (REPO_ROOT / "docs" / "research" / "REFERENCES.md").is_file()


def _query_stdio_mcp_tools(cmd: list[str], *, cwd: Path, env: dict[str, str]) -> set[str]:
    payload = (
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        + "\n"
        + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        + "\n"
    )
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        input=payload,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
    )
    assert proc.returncode == 0, f"MCP server {cmd} failed:\n{proc.stdout}\n{proc.stderr}"
    lines = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    tools_resp = next(r for r in lines if r.get("id") == 2)
    return {t["name"] for t in tools_resp["result"]["tools"]}


def test_boundary_guard_6_suite_mcp_profiles_disjoint_and_bounded(tmp_path: Path) -> None:
    for cfg_path in (
        REPO_ROOT / "plugins" / "qa-suite" / "antigravity" / "mcp_config.json",
        REPO_ROOT / "plugins" / "qa-suite" / "claude-code" / ".mcp.json",
    ):
        cfg = _load_json(cfg_path)["mcpServers"]
        assert cfg["testagent"]["args"] == ["mcp", "--profile", "suite"]
        assert cfg["relman"]["args"] == ["mcp", "--transport", "stdio", "--profile", "suite"]

    env = os.environ.copy()
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{TESTAGENT_DIR}{os.pathsep}{existing_pp}" if existing_pp else str(TESTAGENT_DIR)
    env["TESTAGENT_HOME"] = str(tmp_path / "ta_home")

    ta_tools = _query_stdio_mcp_tools(
        [sys.executable, "-m", "testagent.cli", "mcp", "--profile", "suite"],
        cwd=tmp_path,
        env=env,
    )
    assert len(ta_tools) == 9
    assert "testagent_process_advisor" not in ta_tools
    assert "testagent_comprehension_brief" not in ta_tools

    exe_name = "relman.exe" if sys.platform.startswith("win") else "relman"
    relman_bin = RELMAN_DIR / "bin" / exe_name
    relman_base = [str(relman_bin)] if relman_bin.is_file() else ["go", "run", "./cmd/relman"]
    rm_tools = _query_stdio_mcp_tools(
        [*relman_base, "--data-dir", str(tmp_path / "rm_data"), "mcp", "--transport", "stdio", "--profile", "suite"],
        cwd=RELMAN_DIR,
        env=env,
    )
    assert len(rm_tools) == 12
    assert ta_tools.isdisjoint(rm_tools)
    assert len(ta_tools | rm_tools) == 21
