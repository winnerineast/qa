"""Tests for Axiomatic Design FR-DP lower-triangular matrix verification."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess

from pydantic import ValidationError
import pytest

from testagent.arch import (
    build_arch_map,
    build_fr_design_matrix,
    load_effective_arch_config,
    render_fr_matrix_ascii,
    render_fr_matrix_markdown,
    verify_refactor_in_sandbox,
)
from testagent.arch.rules import render_arch_toml
from testagent.contracts import (
    ArchConfig,
    ArchFrRule,
    ArchModuleNode,
    CommandsConfig,
    RunRecord,
    TargetProfile,
)
from testagent.feedback.mcp_server import McpServer
from testagent.feedback.report import write_report
from testagent.probes.arch_audit import ArchAuditProbe
from testagent.probes.base import ProbeContext
from testagent.store import FindingsStore


def _nodes(*ids: str) -> list[ArchModuleNode]:
    return [ArchModuleNode(id=mid, language="python", loc=10) for mid in ids]


def _profile(name: str, repo: Path) -> TargetProfile:
    return TargetProfile(
        name=name,
        repo=str(repo),
        commands=CommandsConfig(full_suite=[], targeted=[]),
    )


def test_fr_matrix_uncoupled_diagonal() -> None:
    cfg = ArchConfig(
        functional_requirements=[
            ArchFrRule(id="FR1", name="Auth", dp_globs=["auth.py"]),
            ArchFrRule(id="FR2", name="Billing", dp_globs=["billing.py"]),
            ArchFrRule(id="FR3", name="Export", dp_globs=["export.py"]),
        ]
    )
    matrix = build_fr_design_matrix(_nodes("auth.py", "billing.py", "export.py"), {}, [], cfg)
    assert matrix is not None
    assert matrix.status == "uncoupled"
    assert matrix.declared_order == ["FR1", "FR2", "FR3"]
    assert matrix.reordered_order == ["FR1", "FR2", "FR3"]
    assert matrix.declared_upper_violations == 0
    assert matrix.reordered_upper_violations == 0
    assert matrix.coupled_groups == []
    assert [c.relation for c in matrix.cells] == ["self", "self", "self"]


def test_fr_matrix_decoupled_lower_triangular() -> None:
    cfg = ArchConfig(
        functional_requirements=[
            ArchFrRule(id="FR1", name="Core", dp_globs=["core.py"]),
            ArchFrRule(id="FR2", name="Service", dp_globs=["service.py"]),
            ArchFrRule(id="FR3", name="API", dp_globs=["api.py"]),
        ]
    )
    adj = {"service.py": {"core.py"}, "api.py": {"service.py"}}
    matrix = build_fr_design_matrix(_nodes("core.py", "service.py", "api.py"), adj, [], cfg)
    assert matrix is not None
    assert matrix.status == "decoupled"
    assert matrix.declared_upper_violations == 0
    assert matrix.reordered_upper_violations == 0
    assert matrix.coupled_groups == []
    rels = {(c.row_fr, c.col_dp): c for c in matrix.cells}
    assert rels[("FR2", "FR1")].relation == "import"
    assert rels[("FR3", "FR2")].relation == "import"
    assert rels[("FR3", "FR1")].relation == "transitive"
    assert rels[("FR3", "FR1")].witness_path == ["api.py", "service.py", "core.py"]


def test_fr_matrix_out_of_order_upper_triangle_and_enforce_flag(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "core.py").write_text("VALUE = 1\n", encoding="utf-8")
    (repo / "app.py").write_text("import core\n", encoding="utf-8")
    # Declare app (FR1) before core (FR2) -> upper-triangle violation in declared order
    (repo / "testagent.arch.toml").write_text(
        "\n".join(
            [
                "enabled = true",
                "fr_enforce_declared_order = true",
                "",
                "[[functional_requirements]]",
                'id = "FR1"',
                'name = "App"',
                'dp_globs = ["app.py"]',
                "",
                "[[functional_requirements]]",
                'id = "FR2"',
                'name = "Core"',
                'dp_globs = ["core.py"]',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    profile = _profile("fr_order", repo)
    with FindingsStore(profile.name) as store:
        ctx = ProbeContext(
            profile=profile,
            exec_dir=repo,
            target_sha="abc123",
            run_id="run_fr_order",
            router=None,
            store=store,
        )
        out = ArchAuditProbe().run(ctx)

    assert out.summary["fr_matrix_status"] == "decoupled"
    assert out.summary["fr_reordered_order"] == ["FR2", "FR1"]
    assert out.summary["metrics"]["fr_upper_violations"] == 1
    rules = [f.rule_id for f in out.findings]
    assert "arch_fr_upper_triangle" in rules
    assert "arch_fr_coupled" not in rules

    # Disable declared order enforcement -> topological decoupled order satisfies lower-triangularity
    (repo / "testagent.arch.toml").write_text(
        (repo / "testagent.arch.toml").read_text("utf-8").replace(
            "fr_enforce_declared_order = true", "fr_enforce_declared_order = false"
        ),
        encoding="utf-8",
    )
    cfg2, _ = load_effective_arch_config(profile, repo)
    amap2, _ = build_arch_map(repo, target=profile.name, target_sha="abc123", config=cfg2)
    assert amap2.metrics.fr_upper_violations == 0
    assert amap2.fr_matrix is not None
    assert amap2.fr_matrix.reordered_upper_violations == 0


def test_fr_matrix_coupled_transitive_scc_and_break_edges() -> None:
    cfg = ArchConfig(
        functional_requirements=[
            ArchFrRule(id="FR1", name="Alpha", dp_globs=["alpha.py"]),
            ArchFrRule(id="FR2", name="Beta", dp_globs=["beta.py"]),
            ArchFrRule(id="FR3", name="Gamma", dp_globs=["gamma.py"]),
        ]
    )
    adj = {
        "alpha.py": {"beta.py"},
        "beta.py": {"gamma.py"},
        "gamma.py": {"alpha.py"},
    }
    matrix = build_fr_design_matrix(_nodes("alpha.py", "beta.py", "gamma.py"), adj, [], cfg)
    assert matrix is not None
    assert matrix.status == "coupled"
    assert matrix.coupled_groups == [["FR1", "FR2", "FR3"]]
    assert matrix.reordered_upper_violations >= 1
    assert len(matrix.suggested_break_edges) >= 1
    ascii_txt = render_fr_matrix_ascii(matrix)
    assert "[!]" in ascii_txt
    md_txt = render_fr_matrix_markdown(matrix)
    assert "FR1 -> FR2" in md_txt or "FR2 -> FR3" in md_txt


def test_fr_matrix_overlap_unmapped_cochange_and_config_validation() -> None:
    # Overlapping dp_globs couple FR1 and FR2 directly
    cfg_overlap = ArchConfig(
        functional_requirements=[
            ArchFrRule(id="FR1", name="One", dp_globs=["shared.py"]),
            ArchFrRule(id="FR2", name="Two", dp_globs=["shared.py"]),
            ArchFrRule(id="FR3", name="Missing", dp_globs=["missing_*.py"]),
        ]
    )
    m_overlap = build_fr_design_matrix(_nodes("shared.py"), {}, [], cfg_overlap)
    assert m_overlap is not None
    assert m_overlap.status == "coupled"
    assert m_overlap.coupled_groups == [["FR1", "FR2"]]
    assert m_overlap.unmapped_frs == ["FR3"]

    # Co-change inclusion when fr_include_co_change=True
    cfg_co = ArchConfig(
        fr_include_co_change=True,
        functional_requirements=[
            ArchFrRule(id="FR1", name="One", dp_globs=["a.py"]),
            ArchFrRule(id="FR2", name="Two", dp_globs=["b.py"]),
        ],
    )
    m_co = build_fr_design_matrix(_nodes("a.py", "b.py"), {}, [("a.py", "b.py")], cfg_co)
    assert m_co is not None
    assert m_co.status == "coupled"
    assert any(c.relation == "co_change" for c in m_co.cells)

    # Duplicate FR id raises ValidationError; TOML round-trip works
    with pytest.raises(ValidationError):
        ArchConfig(
            functional_requirements=[
                ArchFrRule(id="FR1", name="A", dp_globs=["a.py"]),
                ArchFrRule(id="FR1", name="B", dp_globs=["b.py"]),
            ]
        )

    serialized = render_arch_toml(cfg_co)
    assert '[[functional_requirements]]' in serialized
    assert "fr_include_co_change = true" in serialized


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def test_fr_matrix_e2e_reports_mcp_and_verify_refactor(tmp_path: Path) -> None:
    repo = tmp_path / "app_repo"
    repo.mkdir()
    _git(repo, "init")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "config", "user.email", "test@example.com")

    (repo / "base.py").write_text("import ui\nDATA = ui.RENDER\n", encoding="utf-8")
    (repo / "ui.py").write_text("import base\nRENDER = base.DATA\n", encoding="utf-8")
    (repo / "testagent.arch.toml").write_text(
        "\n".join(
            [
                "enabled = true",
                "max_cycles = 5",
                "entropy_budget_delta = 100",
                "",
                "[[functional_requirements]]",
                'id = "FR1"',
                'name = "Base"',
                'dp_globs = ["base.py"]',
                "",
                "[[functional_requirements]]",
                'id = "FR2"',
                'name = "UI"',
                'dp_globs = ["ui.py"]',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "coupled commit")
    coupled_sha = _git(repo, "rev-parse", "HEAD")

    profile = _profile("fr_e2e", repo)
    with FindingsStore(profile.name) as store:
        ctx = ProbeContext(
            profile=profile,
            exec_dir=repo,
            target_sha=coupled_sha,
            run_id="run_coupled",
            router=None,
            store=store,
        )
        out = ArchAuditProbe().run(ctx)
        assert any(f.rule_id == "arch_fr_coupled" and f.severity == "high" for f in out.findings)

        run_rec = RunRecord(run_id="run_coupled", target=profile.name, target_sha=coupled_sha, status="completed")
        store.start_run(run_rec)
        store.finish_run("run_coupled", "completed")
        run_dir = tmp_path / "run_out"
        md_p, json_p = write_report(run_dir, run_rec, [out], store, duration_s=0.1)
        html_p = md_p.parent / "report.html"

        md_txt = md_p.read_text("utf-8")
        json_obj = json.loads(json_p.read_text("utf-8"))
        html_txt = html_p.read_text("utf-8")
        assert "FR-DP Design Matrix" in md_txt
        assert json_obj["fr_matrix"]["status"] == "coupled"
        assert "fr-upper" in html_txt

    mcp = McpServer(profile_loader=lambda _t: profile)
    resp = mcp.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "testagent_arch_map",
                "arguments": {"target": profile.name, "fr_matrix": True},
            },
        }
    )
    assert resp is not None
    mcp_payload = json.loads(resp["result"]["content"][0]["text"])
    assert mcp_payload["fr_matrix_status"] == "coupled"
    assert mcp_payload["fr_matrix"]["coupled_groups"] == [["FR1", "FR2"]]

    # Verify refactor fails on coupled commit
    vref_bad = verify_refactor_in_sandbox(profile, sha=coupled_sha, run_tests=False)
    assert vref_bad["passed"] is False
    assert vref_bad["fr_ok"] is False
    assert vref_bad["fr_coupled_groups"] == 1

    # Decouple commit: UI depends only on Base
    (repo / "base.py").write_text("DATA = 'ok'\n", encoding="utf-8")
    (repo / "ui.py").write_text("import base\nRENDER = base.DATA\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "decoupled commit")
    decoupled_sha = _git(repo, "rev-parse", "HEAD")

    vref_good = verify_refactor_in_sandbox(profile, sha=decoupled_sha, run_tests=False)
    assert vref_good["passed"] is True
    assert vref_good["fr_ok"] is True
    assert vref_good["fr_matrix_status"] == "decoupled"
    assert vref_good["fr_coupled_groups"] == 0
    assert vref_good["fr_upper_violations"] == 0


def test_testagent_self_fr_matrix_is_decoupled() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    profile = _profile("testagent_fr_self", repo_root)
    cfg, rules_path = load_effective_arch_config(profile, repo_root)
    assert rules_path is not None
    assert len(cfg.functional_requirements) >= 7
    amap, _ = build_arch_map(repo_root, target="testagent_fr_self", config=cfg)
    assert amap.fr_matrix is not None
    assert amap.fr_matrix.status == "decoupled"
    assert amap.metrics.fr_coupled_groups == 0
    assert amap.metrics.fr_upper_violations == 0
    assert amap.metrics.fr_unmapped == 0


def test_infer_initial_arch_rules_with_fr_topological_order_and_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import tomllib

    from testagent import cli
    from testagent.arch.rules import infer_initial_arch_rules
    from testagent.config import render_profile_toml
    from testagent.paths import get_target_dir

    repo = tmp_path / "fr_infer_repo"
    (repo / "ui").mkdir(parents=True)
    (repo / "service").mkdir(parents=True)
    (repo / "core").mkdir(parents=True)
    # Intentionally make UI depend on Service, and Service depend on Core
    (repo / "core" / "types.py").write_text("VALUE = 1\n", encoding="utf-8")
    (repo / "service" / "engine.py").write_text("from core.types import VALUE\nRES = VALUE + 1\n", encoding="utf-8")
    (repo / "ui" / "view.py").write_text("from service.engine import RES\nOUT = RES\n", encoding="utf-8")
    _git(repo, "init")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init layers")

    prof = _profile("fr_infer_target", repo)
    amap, _ = build_arch_map(repo, target=prof.name, config=prof.arch)

    cfg_no_fr = infer_initial_arch_rules(amap)
    assert cfg_no_fr.functional_requirements == []

    cfg_fr = infer_initial_arch_rules(amap, with_fr=True)
    assert len(cfg_fr.functional_requirements) == 3
    # Topological foundation-first order: Core (FR1) -> Service (FR2) -> UI (FR3)
    ordered_names = [fr.name.lower() for fr in cfg_fr.functional_requirements]
    assert ordered_names == ["core", "service", "ui"]

    rendered = render_arch_toml(cfg_fr)
    parsed_cfg = ArchConfig.model_validate(tomllib.loads(rendered))
    adj = {m.id: {e.to_module for e in amap.edges if e.from_module == m.id and e.kind == "import"} for m in amap.modules}
    mat = build_fr_design_matrix(amap.modules, adj, [], parsed_cfg)
    assert mat is not None
    assert mat.status == "decoupled"
    assert mat.declared_upper_violations == 0

    tdir = get_target_dir(prof.name)
    tdir.mkdir(parents=True, exist_ok=True)
    (tdir / "profile.toml").write_text(render_profile_toml(prof), encoding="utf-8")
    rc = cli.main(["arch", "init-rules", "--target", prof.name, "--with-fr"])
    assert rc == 0
    cli_out = capsys.readouterr().out
    assert "[[functional_requirements]]" in cli_out
    assert "fr_enforce_declared_order = true" in cli_out
