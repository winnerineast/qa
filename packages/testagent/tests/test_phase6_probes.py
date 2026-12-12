"""Offline tests for Phase 6 probes (`llm_review`, `test_gap`, `agent_explorer`)."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from testagent.contracts import (
    BudgetConfig,
    CommandsConfig,
    Evidence,
    Finding,
    ModelEndpoint,
    ModelResult,
    ModelTask,
    TargetProfile,
    Tier,
)
from testagent.gateway.budget import BudgetTracker
from testagent.gateway.router import TieredRouter
from testagent.privacy import EgressAuditor, EgressGuard, FilterPipeline, PermissionMatrix, Rehydrator, TokenVault
from testagent.probes import AgentExplorerProbe, LlmReviewProbe, ProbeContext, TestGapProbe
from testagent.sandbox import ExecSandbox
from testagent.store import FindingsStore


class _RoleRouterDriver:
    """Offline mock driver dispatching scripted replies by endpoint_id."""

    driver_name = "mock"

    def __init__(self, handlers: dict[str, object]) -> None:
        self.handlers = handlers
        self.tasks: list[tuple[str, ModelTask]] = []

    def invoke(self, endpoint: ModelEndpoint, task: ModelTask, api_key: str | None = None) -> ModelResult:
        self.tasks.append((endpoint.id, task))
        fn = self.handlers[endpoint.id]
        text = fn(task) if callable(fn) else str(fn)
        return ModelResult(text=text, endpoint_id=endpoint.id, tier=endpoint.tier, model=endpoint.model or "mock")


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout.strip()


def _commit(repo: Path, msg: str) -> str:
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", msg)
    return _git(repo, "rev-parse", "HEAD")


def _init_buggy_repo(tmp_path: Path) -> tuple[Path, str, str]:
    repo = tmp_path / "app"
    (repo / "pkg").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)
    (repo / "AGENTS.md").write_text("# Rules\nNever hide NameError.\n", encoding="utf-8")
    (repo / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "pkg" / "worker.py").write_text("def greet():\n    return 'ok'\n", encoding="utf-8")
    _git(repo, "init")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "config", "user.email", "t@example.com")
    base_sha = _commit(repo, "base")

    (repo / "pkg" / "worker.py").write_text(
        "def greet():\n    return 'ok'\n\ndef buggy_handler(flag: bool):\n    if flag:\n        return MISSING_CONST\n    return 0\n",
        encoding="utf-8",
    )
    head = _commit(repo, "add buggy_handler")
    return repo, base_sha, head


def test_llm_review_t3_rehydration_and_cross_family_corroboration(tmp_path: Path) -> None:
    repo, base_sha, head = _init_buggy_repo(tmp_path)
    pytest_cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"]
    prof = TargetProfile(
        name="p6_rev",
        repo=str(repo),
        commands=CommandsConfig(full_suite=pytest_cmd, targeted=pytest_cmd),
    )

    ep_rev = ModelEndpoint(id="rev-t3", tier=Tier.T3_PUBLIC, driver="mock", model="m1", roles=["review"], family="openai", enabled=True)
    ep_judge = ModelEndpoint(id="judge-t2", tier=Tier.T2_ENTERPRISE, driver="mock", model="m2", roles=["judge"], family="anthropic", enabled=True)

    matrix = PermissionMatrix.load()
    with FindingsStore("p6_rev") as store, TokenVault("p6_rev", db_path=tmp_path / "vault.db") as vault:
        pipe = FilterPipeline(matrix=matrix, vault=vault, profile=prof, project_symbols={"buggy_handler", "greet"})
        rev_tok = vault.get_or_create("code_identifier", "buggy_handler")

        driver = _RoleRouterDriver(
            {
                "rev-t3": json.dumps(
                    {
                        "findings": [
                            {
                                "category": "bug",
                                "severity": "high",
                                "line_start": 6,
                                "line_end": 6,
                                "symbol": rev_tok,
                                "title": f"{rev_tok} references undefined constant",
                                "explanation": f"Calling {rev_tok}(True) raises NameError.",
                            }
                        ]
                    }
                ),
                "judge-t2": json.dumps(
                    {
                        "verdict": "corroborated",
                        "confidence": 0.9,
                        "reason": "Undefined identifier MISSING_CONST confirmed.",
                    }
                ),
            }
        )

        with ExecSandbox(prof, head) as sb:
            guard = EgressGuard(
                pipeline=pipe,
                auditor=EgressAuditor(matrix=matrix),
                file_reader=lambda rel: (sb / rel).read_text(encoding="utf-8"),
                ledger=store,
                run_id="r_p6",
            )
            router = TieredRouter(
                endpoints=[ep_rev, ep_judge],
                drivers={"mock": driver},
                guard=guard,
                budget=BudgetTracker(BudgetConfig()),
                store=store,
                run_id="r_p6",
            )
            ctx = ProbeContext(
                profile=prof,
                exec_dir=sb,
                target_sha=head,
                run_id="r_p6",
                store=store,
                router=router,
                rehydrator=Rehydrator(vault),
                max_tier=Tier.T3_PUBLIC,
                diff_range=f"{base_sha}..{head}",
            )
            out = LlmReviewProbe().run(ctx)
            assert out.status == "ok"
            assert out.summary["files_reviewed"] == 1
            assert len(out.findings) == 1
            f = out.findings[0]
            assert f.status == "corroborated"
            assert f.path == "pkg/worker.py"
            assert f.symbol == "buggy_handler"
            assert "buggy_handler" in f.title
            assert len(store.list_egress_for_run("r_p6")) >= 1

            rev_tasks = [t for ep_id, t in driver.tasks if ep_id == "rev-t3"]
            assert len(rev_tasks) == 1
            assert rev_tasks[0].json_schema == {"type": "object"}
            # Ensure T3 outbound prompt does not leak raw project identifier from raw diff lines.
            prompt_before_file = rev_tasks[0].prompt.split("### FILE:", 1)[0]
            assert "buggy_handler" not in prompt_before_file
            assert "pkg/worker" not in prompt_before_file


def test_test_gap_proves_bug_and_rejects_broken_or_passing_repros(tmp_path: Path) -> None:
    repo, _base, head = _init_buggy_repo(tmp_path)
    pytest_cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"]
    prof = TargetProfile(
        name="p6_gap",
        repo=str(repo),
        commands=CommandsConfig(full_suite=pytest_cmd, targeted=pytest_cmd),
    )
    ep_author = ModelEndpoint(id="auth-t0", tier=Tier.T0_LOCAL, driver="mock", model="m1", roles=["author"], family="local", enabled=True)

    matrix = PermissionMatrix.load()
    cand = Finding(
        fingerprint="c1",
        probe="static_lint",
        category="bug",
        severity="high",
        title="F821: Undefined name MISSING_CONST",
        path="pkg/worker.py",
        line_start=6,
        line_end=6,
        symbol="buggy_handler",
        rule_id="F821",
        evidence=[Evidence(kind="code_location", detail="pkg/worker.py:6 MISSING_CONST")],
        status="unconfirmed",
        sources=["static_lint"],
        target_sha=head,
    )

    with FindingsStore("p6_gap") as store, TokenVault("p6_gap", db_path=tmp_path / "v2.db") as vault:
        pipe = FilterPipeline(matrix=matrix, vault=vault, profile=prof)
        with ExecSandbox(prof, head) as sb:
            def _make_ctx(reply_text: str) -> ProbeContext:
                driver = _RoleRouterDriver({"auth-t0": reply_text})
                guard = EgressGuard(
                    pipeline=pipe,
                    auditor=EgressAuditor(matrix=matrix),
                    file_reader=lambda rel: (sb / rel).read_text(encoding="utf-8"),
                )
                router = TieredRouter(
                    endpoints=[ep_author],
                    drivers={"mock": driver},
                    guard=guard,
                    budget=BudgetTracker(BudgetConfig()),
                )
                return ProbeContext(
                    profile=prof,
                    exec_dir=sb,
                    target_sha=head,
                    run_id="r_gap",
                    store=store,
                    router=router,
                    rehydrator=Rehydrator(vault),
                    max_tier=Tier.T0_LOCAL,
                    candidate_findings=[cand],
                )

            good_repro = "from pkg.worker import buggy_handler\n\ndef test_repro_bug():\n    assert buggy_handler(True) == 0\n"
            out_ok = TestGapProbe().run(_make_ctx(json.dumps({"test_code": good_repro, "explanation": "Triggers NameError"})))
            assert out_ok.status == "ok"
            assert out_ok.summary["proven"] == 1
            assert out_ok.findings[0].status == "proven"
            assert out_ok.findings[0].repro is not None
            assert out_ok.findings[0].repro.test_patch is not None

            pass_repro = "from pkg.worker import buggy_handler\n\ndef test_repro_bug():\n    assert buggy_handler(False) == 0\n"
            out_pass = TestGapProbe().run(_make_ctx(json.dumps({"test_code": pass_repro, "explanation": "No failure"})))
            assert out_pass.summary["proven"] == 0
            assert out_pass.summary["refuted"] == 1

            bad_repro = "import nonexistent_module_xyz\n\ndef test_repro_bug():\n    assert True\n"
            out_bad = TestGapProbe().run(_make_ctx(json.dumps({"test_code": bad_repro, "explanation": "Broken import"})))
            assert out_bad.summary["proven"] == 0
            assert out_bad.summary["invalid_repro"] == 1

            exp_out = AgentExplorerProbe().run(_make_ctx("{}"))
            assert exp_out.status == "skipped_by_policy"


def test_llm_review_probe_honors_min_tier_over_t0_endpoint(tmp_path: Path) -> None:
    repo, base_sha, head = _init_buggy_repo(tmp_path)
    pytest_cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"]
    prof = TargetProfile(
        name="p6_mintier",
        repo=str(repo),
        commands=CommandsConfig(full_suite=pytest_cmd, targeted=pytest_cmd),
    )
    ep_t0 = ModelEndpoint(id="rev-t0", tier=Tier.T0_LOCAL, driver="mock", model="m0", roles=["review"], family="local", enabled=True)
    ep_t3 = ModelEndpoint(id="rev-t3", tier=Tier.T3_PUBLIC, driver="mock", model="m3", roles=["review"], family="openai", enabled=True)
    ep_j3 = ModelEndpoint(id="judge-t3", tier=Tier.T3_PUBLIC, driver="mock", model="mj", roles=["judge"], family="anthropic", enabled=True)

    driver = _RoleRouterDriver(
        {
            "rev-t0": json.dumps({"findings": []}),
            "rev-t3": json.dumps(
                {
                    "findings": [
                        {
                            "category": "bug",
                            "severity": "high",
                            "line_start": 6,
                            "line_end": 6,
                            "symbol": "buggy_handler",
                            "title": "Undefined identifier",
                            "explanation": "NameError on True branch.",
                        }
                    ]
                }
            ),
            "judge-t3": json.dumps({"verdict": "corroborated", "confidence": 0.9, "reason": "Confirmed"}),
        }
    )

    matrix = PermissionMatrix.load()
    with FindingsStore("p6_mintier") as store, TokenVault("p6_mintier", db_path=tmp_path / "v_mt.db") as vault:
        pipe = FilterPipeline(matrix=matrix, vault=vault, profile=prof)
        with ExecSandbox(prof, head) as sb:
            guard = EgressGuard(
                pipeline=pipe,
                auditor=EgressAuditor(matrix=matrix),
                file_reader=lambda rel: (sb / rel).read_text(encoding="utf-8"),
                ledger=store,
                run_id="r_mt",
            )
            router = TieredRouter(
                endpoints=[ep_t0, ep_t3, ep_j3],
                drivers={"mock": driver},
                guard=guard,
                budget=BudgetTracker(BudgetConfig()),
                store=store,
                run_id="r_mt",
            )
            ctx = ProbeContext(
                profile=prof,
                exec_dir=sb,
                target_sha=head,
                run_id="r_mt",
                store=store,
                router=router,
                rehydrator=Rehydrator(vault),
                min_tier=Tier.T3_PUBLIC,
                max_tier=Tier.T3_PUBLIC,
                diff_range=f"{base_sha}..{head}",
            )
            out = LlmReviewProbe().run(ctx)
            assert out.status == "ok"
            assert out.summary["files_reviewed"] == 1
            called_ids = [ep_id for ep_id, _ in driver.tasks]
            assert "rev-t0" not in called_ids
            assert "rev-t3" in called_ids
            assert "judge-t3" in called_ids


def test_test_gap_rejects_static_ast_repro_for_runtime_bug(tmp_path: Path) -> None:
    repo, _base, head = _init_buggy_repo(tmp_path)
    pytest_cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"]
    prof = TargetProfile(
        name="p6_gap_static",
        repo=str(repo),
        commands=CommandsConfig(full_suite=pytest_cmd, targeted=pytest_cmd),
    )
    ep_author = ModelEndpoint(id="auth-t0", tier=Tier.T0_LOCAL, driver="mock", model="m1", roles=["author"], family="local", enabled=True)
    cand = Finding(
        fingerprint="c_rt",
        probe="static_lint",
        category="bug",
        severity="high",
        title="F821: Undefined name MISSING_CONST",
        path="pkg/worker.py",
        line_start=6,
        line_end=6,
        symbol="buggy_handler",
        rule_id="F821",
        evidence=[Evidence(kind="code_location", detail="pkg/worker.py:6 MISSING_CONST")],
        status="unconfirmed",
        sources=["static_lint"],
        target_sha=head,
    )
    static_only_repro = (
        "import ast\nfrom pathlib import Path\n\n"
        "def test_repro_bug():\n"
        "    tree = ast.parse(Path('pkg/worker.py').read_text(encoding='utf-8'))\n"
        "    assert False, f'static check found {len(tree.body)}'\n"
    )
    runtime_repro = (
        "from pkg.worker import buggy_handler\n\n"
        "def test_repro_bug():\n"
        "    assert buggy_handler(True) == 0\n"
    )
    matrix = PermissionMatrix.load()
    with FindingsStore("p6_gap_static") as store, TokenVault("p6_gap_static", db_path=tmp_path / "v_gs.db") as vault:
        pipe = FilterPipeline(matrix=matrix, vault=vault, profile=prof)
        with ExecSandbox(prof, head) as sb:
            guard = EgressGuard(
                pipeline=pipe,
                auditor=EgressAuditor(matrix=matrix),
                file_reader=lambda rel: (sb / rel).read_text(encoding="utf-8"),
            )
            driver_static = _RoleRouterDriver({"auth-t0": json.dumps({"test_code": static_only_repro, "explanation": "Static AST"})})
            ctx_static = ProbeContext(
                profile=prof,
                exec_dir=sb,
                target_sha=head,
                run_id="r_gs1",
                store=store,
                router=TieredRouter(endpoints=[ep_author], drivers={"mock": driver_static}, guard=guard, budget=BudgetTracker(BudgetConfig())),
                rehydrator=Rehydrator(vault),
                max_tier=Tier.T0_LOCAL,
                candidate_findings=[cand],
            )
            out_static = TestGapProbe().run(ctx_static)
            assert out_static.summary["proven"] == 0
            assert out_static.summary["invalid_repro"] == 1
            assert out_static.summary["rejected_static_only"] == 1

            driver_rt = _RoleRouterDriver({"auth-t0": json.dumps({"test_code": runtime_repro, "explanation": "Runtime NameError"})})
            ctx_rt = ProbeContext(
                profile=prof,
                exec_dir=sb,
                target_sha=head,
                run_id="r_gs2",
                store=store,
                router=TieredRouter(endpoints=[ep_author], drivers={"mock": driver_rt}, guard=guard, budget=BudgetTracker(BudgetConfig())),
                rehydrator=Rehydrator(vault),
                max_tier=Tier.T0_LOCAL,
                candidate_findings=[cand],
            )
            out_rt = TestGapProbe().run(ctx_rt)
            assert out_rt.summary["proven"] == 1
            assert out_rt.summary["rejected_static_only"] == 0


def test_llm_review_records_zero_content_json_diagnostics(tmp_path: Path) -> None:
    repo, base_sha, head = _init_buggy_repo(tmp_path)
    pytest_cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"]
    prof = TargetProfile(
        name="p6_jdiag",
        repo=str(repo),
        commands=CommandsConfig(full_suite=pytest_cmd, targeted=pytest_cmd),
    )
    ep_rev = ModelEndpoint(id="rev-t2", tier=Tier.T2_ENTERPRISE, driver="mock", model="m2", roles=["review"], family="anthropic", enabled=True)
    driver = _RoleRouterDriver({"rev-t2": "SENSITIVE_CANARY_TEXT without any braces"})
    matrix = PermissionMatrix.load()
    with FindingsStore("p6_jdiag") as store, TokenVault("p6_jdiag", db_path=tmp_path / "vj.db") as vault:
        pipe = FilterPipeline(matrix=matrix, vault=vault, profile=prof)
        with ExecSandbox(prof, head) as sb:
            guard = EgressGuard(
                pipeline=pipe,
                auditor=EgressAuditor(matrix=matrix),
                file_reader=lambda rel: (sb / rel).read_text(encoding="utf-8"),
            )
            router = TieredRouter(
                endpoints=[ep_rev],
                drivers={"mock": driver},
                guard=guard,
                budget=BudgetTracker(BudgetConfig()),
            )
            out = LlmReviewProbe().run(
                ProbeContext(
                    profile=prof,
                    exec_dir=sb,
                    target_sha=head,
                    run_id="r_jd",
                    store=store,
                    router=router,
                    rehydrator=Rehydrator(vault),
                    min_tier=Tier.T2_ENTERPRISE,
                    max_tier=Tier.T2_ENTERPRISE,
                    diff_range=f"{base_sha}..{head}",
                )
            )
            assert out.summary["json_parse_failures"] == 1
            diags = out.summary["json_diagnostics"]
            assert len(diags) == 1
            assert diags[0]["failure_kind"] == "no_json_object"
            assert diags[0]["endpoint_id"] == "rev-t2"
            assert "SENSITIVE_CANARY_TEXT" not in json.dumps(diags)


def _init_git_repo(repo: Path, files: dict[str, str]) -> str:
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True, capture_output=True)
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)
    return subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()


def test_test_gap_js_repro_treesitter_syntax_and_unsupported_skip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if shutil.which("node") is None:
        pytest.skip("node binary not available on PATH")

    repo = tmp_path / "js_gap"
    head = _init_git_repo(
        repo,
        {
            "package.json": '{"name": "js-gap", "type": "module"}\n',
            "src/calc.js": "export function multiply(a, b) {\n    return a + b;\n}\n",
            "docs/notes.txt": "plain text doc\n",
        },
    )
    prof = TargetProfile(
        name="p6_js",
        repo=str(repo),
        commands=CommandsConfig(full_suite=["node", "--test"], targeted=["node", "--test", "{test_file}"]),
    )
    ep_author = ModelEndpoint(
        id="auth-t0", tier=Tier.T0_LOCAL, driver="mock", model="m1", roles=["author"], family="local", enabled=True
    )
    matrix = PermissionMatrix.load()

    with FindingsStore("p6_js") as store, TokenVault("p6_js", db_path=tmp_path / "vjs.db") as vault:
        pipe = FilterPipeline(matrix=matrix, vault=vault, profile=prof, project_symbols={"multiply"})
        js_cand = Finding(
            fingerprint="js1",
            probe="static_lint",
            category="bug",
            severity="high",
            title="multiply adds instead of multiplying",
            path="src/calc.js",
            line_start=2,
            line_end=2,
            evidence=[Evidence(kind="code_location", detail="wrong operator")],
            status="unconfirmed",
            sources=["static_lint"],
            target_sha=head,
        )
        txt_cand = Finding(
            fingerprint="txt1",
            probe="static_lint",
            category="bug",
            severity="high",
            title="text doc issue",
            path="docs/notes.txt",
            line_start=1,
            line_end=1,
            evidence=[Evidence(kind="code_location", detail="txt note")],
            status="unconfirmed",
            sources=["static_lint"],
            target_sha=head,
        )

        with ExecSandbox(prof, head) as sb:
            guard = EgressGuard(
                pipeline=pipe,
                auditor=EgressAuditor(matrix=matrix),
                file_reader=lambda rel: (sb / rel).read_text(encoding="utf-8"),
            )

            # 1) Unsupported file extension alone -> skipped_by_policy
            out_unsup = TestGapProbe().run(
                ProbeContext(
                    profile=prof,
                    exec_dir=sb,
                    target_sha=head,
                    run_id="r_js_u",
                    store=store,
                    router=TieredRouter(
                        endpoints=[ep_author],
                        drivers={"mock": _RoleRouterDriver({"auth-t0": "{}"})},
                        guard=guard,
                        budget=BudgetTracker(BudgetConfig()),
                    ),
                    rehydrator=Rehydrator(vault),
                    max_tier=Tier.T0_LOCAL,
                    candidate_findings=[txt_cand],
                )
            )
            assert out_unsup.status == "skipped_by_policy"
            assert out_unsup.summary["reason"] == "unsupported_language"

            # 2) Syntax-broken JS repro -> rejected by Tree-sitter before execution
            import testagent.probes.test_gap as tg_mod

            orig_run = tg_mod.run
            run_calls: list[list[str]] = []

            def _tracked_run(cmd, **kwargs):
                run_calls.append(list(cmd))
                return orig_run(cmd, **kwargs)

            monkeypatch.setattr(tg_mod, "run", _tracked_run)
            bad_js = "export function ( { ;;;"
            out_bad = TestGapProbe().run(
                ProbeContext(
                    profile=prof,
                    exec_dir=sb,
                    target_sha=head,
                    run_id="r_js_bad",
                    store=store,
                    router=TieredRouter(
                        endpoints=[ep_author],
                        drivers={"mock": _RoleRouterDriver({"auth-t0": json.dumps({"test_code": bad_js, "explanation": "broken"})})},
                        guard=guard,
                        budget=BudgetTracker(BudgetConfig()),
                    ),
                    rehydrator=Rehydrator(vault),
                    max_tier=Tier.T0_LOCAL,
                    candidate_findings=[js_cand],
                )
            )
            assert out_bad.summary["invalid_repro"] == 1
            assert out_bad.summary["proven"] == 0
            assert run_calls == []
            monkeypatch.setattr(tg_mod, "run", orig_run)

            # 3) Real failing Node runtime repro -> proven with {test_file} substituted
            tok_mul = vault.get_or_create("code_identifier", "multiply")
            good_js = (
                "import test from 'node:test';\n"
                "import assert from 'node:assert/strict';\n"
                f"import {{ {tok_mul} }} from '../src/calc.js';\n"
                "test('repro', () => {\n"
                f"  assert.equal({tok_mul}(3, 4), 12);\n"
                "});\n"
            )
            out_ok = TestGapProbe().run(
                ProbeContext(
                    profile=prof,
                    exec_dir=sb,
                    target_sha=head,
                    run_id="r_js_ok",
                    store=store,
                    router=TieredRouter(
                        endpoints=[ep_author],
                        drivers={"mock": _RoleRouterDriver({"auth-t0": json.dumps({"test_code": good_js, "explanation": "3*4 != 7"})})},
                        guard=guard,
                        budget=BudgetTracker(BudgetConfig()),
                    ),
                    rehydrator=Rehydrator(vault),
                    max_tier=Tier.T0_LOCAL,
                    candidate_findings=[js_cand],
                )
            )
            assert out_ok.status == "ok"
            assert out_ok.summary["proven"] == 1
            assert len(out_ok.findings) == 1
            repro = out_ok.findings[0].repro
            assert repro is not None
            assert repro.command == ["node", "--test", "tests/_testagent_repro_1.test.js"]
            assert "tests/_testagent_repro_1.test.js" in repro.test_patch
