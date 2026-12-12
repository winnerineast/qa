"""Tests for Phase 7 stdio MCP server and FindingsStore query helpers."""

from __future__ import annotations

import difflib
import io
import json
from pathlib import Path
import subprocess
import sys

from testagent.contracts import CommandsConfig, Evidence, Finding, Repro, RunRecord, TargetProfile
from testagent.feedback import McpServer, serve_stdio
from testagent.store import FindingsStore


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout.strip()


def _commit(repo: Path, msg: str) -> str:
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", msg)
    return _git(repo, "rev-parse", "HEAD")


def test_mcp_server_queries_and_verify_fix(tmp_path: Path) -> None:
    repo = tmp_path / "app"
    (repo / "pkg").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)
    (repo / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "pkg" / "math_ops.py").write_text("def double(x: int) -> int:\n    return x\n", encoding="utf-8")
    _git(repo, "init")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "config", "user.email", "t@example.com")
    buggy_sha = _commit(repo, "buggy")

    (repo / "pkg" / "math_ops.py").write_text("def double(x: int) -> int:\n    return x * 2\n", encoding="utf-8")
    fixed_sha = _commit(repo, "fixed")

    pytest_cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"]
    prof = TargetProfile(
        name="mcp_demo",
        repo=str(repo),
        commands=CommandsConfig(full_suite=pytest_cmd, targeted=pytest_cmd),
    )

    repro_code = "from pkg.math_ops import double\n\ndef test_repro():\n    assert double(3) == 6\n"
    test_patch = "".join(
        difflib.unified_diff([], repro_code.splitlines(keepends=True), fromfile="/dev/null", tofile="b/tests/test_repro_mcp.py", n=0)
    )
    finding = Finding(
        fingerprint="fp_math_1",
        probe="test_gap",
        category="bug",
        severity="high",
        title="double returns x instead of x*2",
        path="pkg/math_ops.py",
        line_start=2,
        rule_id="bug",
        evidence=[Evidence(kind="repro_test", detail="failed at buggy commit")],
        repro=Repro(command=[*pytest_cmd, "tests/test_repro_mcp.py"], test_patch=test_patch),
        status="proven",
        sources=["test_gap"],
        target_sha=buggy_sha,
    )

    with FindingsStore("mcp_demo") as store:
        store.start_run(RunRecord(run_id="run_1", target="mcp_demo", target_sha=buggy_sha))
        store.upsert_finding(finding, "run_1")
        store.finish_run("run_1", "completed")

    srv = McpServer(profile_loader=lambda _t: prof)
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "testagent_latest_run", "arguments": {"target": "mcp_demo"}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "testagent_list_findings", "arguments": {"target": "mcp_demo", "severity": "high"}}},
        {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "testagent_get_finding", "arguments": {"target": "mcp_demo", "fingerprint": "fp_math_1"}}},
        {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "testagent_verify_fix", "arguments": {"target": "mcp_demo", "fingerprint": "fp_math_1", "sha": buggy_sha}}},
        {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "testagent_verify_fix", "arguments": {"target": "mcp_demo", "fingerprint": "fp_math_1", "sha": fixed_sha}}},
        {"jsonrpc": "2.0", "id": 8, "method": "prompts/list"},
        {
            "jsonrpc": "2.0",
            "id": 9,
            "method": "prompts/get",
            "params": {"name": "testagent_full_suite_with_fr", "arguments": {"repo_or_target": "mcp_demo", "mode": "deep"}},
        },
        {"jsonrpc": "2.0", "id": 10, "method": "prompts/get", "params": {"name": "nonexistent_prompt", "arguments": {}}},
    ]
    in_stream = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
    out_stream = io.StringIO()
    assert serve_stdio(in_stream, out_stream, server=srv) == 0

    responses = {r["id"]: r for r in (json.loads(line) for line in out_stream.getvalue().splitlines())}
    assert 1 in responses and "tools" in responses[1]["result"]["capabilities"]
    assert "prompts" in responses[1]["result"]["capabilities"]
    assert len(responses[2]["result"]["tools"]) == 17
    assert {
        "testagent_set_lifecycle",
        "testagent_arch_map",
        "testagent_arch_plan",
        "testagent_verify_refactor",
        "testagent_check",
        "testagent_plan_check",
        "testagent_comprehension_brief",
        "testagent_process_advisor",
        "testagent_arch_init_rules",
        "testagent_full_audit",
        "testagent_bench_validate",
        "testagent_bench_run",
        "testagent_bench_compare",
    }.issubset({t["name"] for t in responses[2]["result"]["tools"]})

    prompts_list = responses[8]["result"]["prompts"]
    assert {p["name"] for p in prompts_list} == {
        "testagent_full_suite_with_fr",
        "testagent_refactor_closed_loop",
    }
    prompt_msg = responses[9]["result"]["messages"][0]["content"]["text"]
    assert "testagent_full_audit" in prompt_msg and "testagent.arch.toml" in prompt_msg and "deep" in prompt_msg
    assert responses[10]["error"]["code"] == -32602

    latest_payload = json.loads(responses[3]["result"]["content"][0]["text"])
    assert latest_payload["run"]["run_id"] == "run_1"

    list_payload = json.loads(responses[4]["result"]["content"][0]["text"])
    assert list_payload["count"] == 1

    get_payload = json.loads(responses[5]["result"]["content"][0]["text"])
    assert get_payload["finding"]["symbol"] is None
    assert get_payload["finding"]["path"] == "pkg/math_ops.py"

    verify_buggy = json.loads(responses[6]["result"]["content"][0]["text"])
    assert verify_buggy["fixed"] is False
    assert verify_buggy["lifecycle"] == "regressed"

    verify_fixed = json.loads(responses[7]["result"]["content"][0]["text"])
    assert verify_fixed["fixed"] is True
    assert verify_fixed["lifecycle"] == "verified_fixed"
    assert _git(repo, "status", "--porcelain") == ""
