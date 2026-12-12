"""Tests for target adapters and OntologyAgent `action_tracking.md` parser."""

from __future__ import annotations

from pathlib import Path
import subprocess

from testagent.contracts import CommandsConfig, TargetProfile
from testagent.targets import (
    GenericTargetAdapter,
    OntologyAgentTargetAdapter,
    get_target_adapter,
    parse_action_tracking_markdown,
)


def _make_profile(repo: Path, *, convention: str = "ontologyagent") -> TargetProfile:
    return TargetProfile(
        name="oa_fixture",
        repo=str(repo),
        convention=convention,  # type: ignore[arg-type]
        commands=CommandsConfig(full_suite=["pytest"], targeted=["pytest"]),
    )


def test_parse_action_tracking_variants(tmp_path: Path) -> None:
    prof = _make_profile(tmp_path)
    md = "\n".join(
        [
            "| # | Task | Priority | Milestone Gate | Who | Status |",
            "|---|---|---|---|---|---|",
            "| ACT-119 | **Section Chunking (`DESIGN.md` §17.1, `docs/tasks/ACT-119.md`, `core/parse_pool.py`, `tests/test_act119_chunking.py`, `55f9bf2`)**: Desc with escaped \\| pipe `[Document: a \\| b]`. | High | Gate | Dev | **Unverified** |",
            "| ACT-124 | **Admin Roles (`docs/tasks/ACT-124.md`, `core/capabilities.py`, `e25e545`)**: Not yet finished. | High | Security | Dev | **Open** |",
            "| ACT-125 | **Retry & Redaction (`docs/tasks/ACT-125.md`, `core/kb_ingest.py`, `tests/test_act125_retry.py`, `1fffdb6`; mode in `adapters/ui_gateway/privacy.py`, `tests/test_act125_anon.py`, `55f9bf2`)**: Details. | Medium | Hygiene | Dev | **Unverified** |",
            "| ACT-134 | **Query Log (`docs/design/query_log.md`, `docs/tasks/ACT-134.md`, `core/query_log.py`, `tests/test_act134_query.py`)**: Steps: step 1 `e896330` and `604f5e4`; step 2 `bab0979`; Status: **Unverified**. | High | Eval | Dev | **Unverified** |",
            "| ACT-143 | **Compound (`docs/tasks/ACT-143.md`, `core/query_parser.py`, `tests/test_act143_typo.py`, `13f5711`)**: Notes. | High | RAG | Dev | **Unverified** |",
            "| ACT-144 | **TableKV (`DESIGN.md` §18, `docs/tasks/ACT-144.md`, `core/parse_pool.py`, `tests/test_act144_table.py`, `9beb151`)**: Emits `[Table: x | Columns: y]` chunks. | High | Tables | Dev | **Unverified** |",
            "| ACT-145 | **Modular Chatbot & `/api/v2/chat/*` (`DESIGN.md` §19, `docs/tasks/ACT-145.md`, `chatbot/contracts.py`, `tests/test_act145_chat.py`, `da0246f`, `dddad3c`)**: (`/api/v2/chat/*`). | High | Chatbot | Dev | **Unverified** |",
            "| ACT-146 | **PlanExecuteLoop (`Run A/B/C`, `docs/tasks/ACT-146.md`, `chatbot/orchestrator/plan_execute.py`, `tests/test_act146_plan.py`, `53cc23d`)**: Revert proofs: restored passed (`7d2f2b99e6ca`). Status: **Unverified**. | High | Chatbot | Dev | **Unverified** |",
            "| ACT-147 | **Standalone MCP (`docs/tasks/ACT-147.md`, `chatbot/providers/mcp_http.py`, `tests/test_act147_mcp.py`, `f909a95`)**: Revert proofs: restored passed (`d2c01c3db72f`, `e2ab37a40296`). Status: **Unverified**. | High | Chatbot | Dev | **Unverified** |",
        ]
    )

    claims = parse_action_tracking_markdown(md, prof)
    by_id = {c.claim_id: c for c in claims}
    assert len(claims) == 9
    assert by_id["ACT-144"].status == "Unverified"
    assert by_id["ACT-144"].commits == ["9beb151"]
    assert by_id["ACT-144"].declared_tests == ["tests/test_act144_table.py"]

    c119 = by_id["ACT-119"]
    assert c119.status == "Unverified"
    assert c119.commits == ["55f9bf2"]
    assert c119.brief_path == "docs/tasks/ACT-119.md"
    assert c119.declared_tests == ["tests/test_act119_chunking.py"]
    assert "core/parse_pool.py" in c119.declared_files
    assert "DESIGN.md" in c119.declared_files

    c124 = by_id["ACT-124"]
    assert c124.status == "Open"

    c125 = by_id["ACT-125"]
    assert c125.commits == ["1fffdb6", "55f9bf2"]
    assert c125.declared_tests == ["tests/test_act125_retry.py", "tests/test_act125_anon.py"]
    assert "core/kb_ingest.py" in c125.declared_files
    assert "adapters/ui_gateway/privacy.py" in c125.declared_files

    c134 = by_id["ACT-134"]
    assert c134.commits == ["e896330", "604f5e4", "bab0979"]
    assert c134.declared_tests == ["tests/test_act134_query.py"]
    assert "core/query_log.py" in c134.declared_files

    c145 = by_id["ACT-145"]
    assert c145.commits == ["da0246f", "dddad3c"]
    assert "/api/v2/chat/*" not in c145.declared_files
    assert c145.declared_tests == ["tests/test_act145_chat.py"]

    c146 = by_id["ACT-146"]
    assert c146.commits == ["53cc23d"]
    assert "7d2f2b99e6ca" not in c146.commits

    c147 = by_id["ACT-147"]
    assert c147.commits == ["f909a95"]
    assert "d2c01c3db72f" not in c147.commits
    assert "e2ab37a40296" not in c147.commits


def test_adapter_reads_from_git_repo_and_filters_unverified(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "action_tracking.md").write_text(
        "\n".join(
            [
                "| # | Task | Priority | Milestone Gate | Who | Status |",
                "|---|---|---|---|---|---|",
                "| ACT-1 | **Done (`docs/tasks/ACT-1.md`, `pkg/a.py`, `tests/test_act1.py`, `1234abc`)**: ok | High | M1 | Dev | **Unverified** |",
                "| ACT-2 | **Open (`docs/tasks/ACT-2.md`, `pkg/b.py`)**: todo | Low | M1 | Dev | **Open** |",
            ]
        ),
        encoding="utf-8",
    )
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

    oa_prof = _make_profile(repo, convention="ontologyagent")
    adapter = get_target_adapter(oa_prof)
    assert isinstance(adapter, OntologyAgentTargetAdapter)
    all_claims = adapter.load_all_claims(repo, oa_prof)
    unverified = adapter.load_unverified_claims(repo, oa_prof)
    assert len(all_claims) == 2
    assert [c.claim_id for c in unverified] == ["ACT-1"]

    gen_prof = _make_profile(repo, convention="generic")
    gen_adapter = get_target_adapter(gen_prof)
    assert isinstance(gen_adapter, GenericTargetAdapter)
    assert gen_adapter.load_unverified_claims(repo, gen_prof) == []
