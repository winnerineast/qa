"""Heterogeneous multi-language (Python + JS/Node + Go) offline acceptance suite."""

from __future__ import annotations

import difflib
import json
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from testagent import cli
from testagent.config import load_target_profile
from testagent.contracts import (
    BudgetConfig,
    CommandsConfig,
    Evidence,
    Finding,
    ModelEndpoint,
    ModelResult,
    ModelTask,
    Repro,
    TargetProfile,
    Tier,
)
from testagent.feedback import run_fix_loop
from testagent.gateway.budget import BudgetTracker
from testagent.gateway.router import TieredRouter
from testagent.languages import LanguageSpec
from testagent.paths import get_models_config_path, get_target_dir
from testagent.privacy import EgressAuditor, EgressGuard, FilterPipeline, PermissionMatrix, Rehydrator, TokenVault
from testagent.privacy.pipeline import DeniedFile
from testagent.probes import ProbeContext, StaticLintProbe, TestGapProbe
from testagent.sandbox import ExecSandbox
from testagent.store import FindingsStore


class _SeqDriver:
    """Offline mock driver returning pre-scripted replies sequentially."""

    driver_name = "mock"

    def __init__(self, replies: list[str]) -> None:
        self._replies = list(replies)
        self.calls = 0

    def invoke(self, endpoint: ModelEndpoint, task: ModelTask, api_key: str | None = None) -> ModelResult:
        idx = min(self.calls, len(self._replies) - 1)
        self.calls += 1
        return ModelResult(
            text=self._replies[idx],
            endpoint_id=endpoint.id,
            tier=endpoint.tier,
            model=endpoint.model or "mock",
        )


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout.strip()


def _commit_files(repo: Path, branch: str, files: dict[str, str], msg: str) -> str:
    if not (repo / ".git").exists():
        repo.mkdir(parents=True, exist_ok=True)
        _git(repo, "init", "-b", branch)
        _git(repo, "config", "user.name", "Test")
        _git(repo, "config", "user.email", "t@example.com")
    elif _git(repo, "rev-parse", "--abbrev-ref", "HEAD") != branch:
        branches = _git(repo, "branch", "--list", branch)
        if branches:
            _git(repo, "checkout", branch)
        else:
            _git(repo, "checkout", "-b", branch)
    for rel, text in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", msg)
    return _git(repo, "rev-parse", "HEAD")


def _configure_t3_mock_endpoint() -> None:
    get_models_config_path().write_text(
        '[[endpoint]]\nid = "mock-t3"\ntier = "T3_PUBLIC"\ndriver = "mock"\n'
        'model = "mock-public"\nroles = ["triage", "review", "judge", "author"]\nfamily = "openai"\n',
        encoding="utf-8",
    )


def test_polyglot_python_and_js_offline_e2e(tmp_path: Path) -> None:
    # 1) Python repo: zero-config init + --diff-only baseline filtering + multi-attempt FixLoop
    py_repo = tmp_path / "py_poly"
    base_sha = _commit_files(
        py_repo,
        "main",
        {
            "pyproject.toml": "[project]\nname='py-poly'\n",
            "pkg/__init__.py": "",
            "pkg/legacy.py": "def legacy_fn():\n    return MISSING_BASELINE_VAR\n",
            "pkg/calc.py": "def triple(n: int) -> int:\n    return n * 3\n",
        },
        "baseline commit",
    )
    head_sha = _commit_files(
        py_repo,
        "main",
        {
            "pkg/calc.py": "def triple(n: int) -> int:\n    return n * 2\n",
        },
        "introduce triple bug",
    )

    _configure_t3_mock_endpoint()
    assert cli.main(["init", "--repo", str(py_repo), "--target", "py_poly"]) == 0
    py_prof = load_target_profile("py_poly")
    pytest_cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"]
    py_prof = py_prof.model_copy(
        update={"commands": py_prof.commands.model_copy(update={"full_suite": pytest_cmd, "targeted": pytest_cmd})}
    )

    assert cli.main(["matrix", "explain", "--target", "py_poly", "--endpoint", "mock-t3", "--all"]) == 0

    matrix = PermissionMatrix.load()
    with FindingsStore("py_poly") as store, TokenVault("py_poly", db_path=tmp_path / "v_py.db") as vault:
        with ExecSandbox(py_prof, head_sha) as sb:
            out_lint = StaticLintProbe().run(
                ProbeContext(
                    profile=py_prof,
                    exec_dir=sb,
                    target_sha=head_sha,
                    run_id="r_py_diff",
                    store=store,
                    diff_range=f"{base_sha}..{head_sha}",
                    diff_only=True,
                )
            )
            assert out_lint.summary["filtered_baseline_findings"] >= 1
            assert all(f.path != "pkg/legacy.py" for f in out_lint.findings)

            # Multi-attempt FixLoop: attempt 1 bad patch triggers retry; attempt 2 fixes pkg/calc.py
            repro_code = "from pkg.calc import triple\n\ndef test_repro():\n    assert triple(4) == 12\n"
            repro_patch = "".join(
                difflib.unified_diff(
                    [], repro_code.splitlines(keepends=True), fromfile="/dev/null", tofile="b/tests/test_repro_py.py", n=0
                )
            )
            finding = Finding(
                fingerprint="fp_py_triple",
                probe="test_gap",
                category="bug",
                severity="high",
                title="triple multiplies by 2 instead of 3",
                path="pkg/calc.py",
                line_start=2,
                rule_id="bug",
                evidence=[Evidence(kind="repro_test", detail="8 != 12")],
                repro=Repro(command=[*pytest_cmd, "tests/test_repro_py.py"], test_patch=repro_patch),
                status="proven",
                sources=["test_gap"],
                target_sha=head_sha,
            )
            store.upsert_finding(finding, "r_py_seed")
            pipe = FilterPipeline(matrix=matrix, vault=vault, profile=py_prof, project_symbols={"triple"})
            bad_patch = (
                "--- a/pkg/calc.py\n+++ b/pkg/calc.py\n@@ -1,2 +1,2 @@\n"
                " def triple(n: int) -> int:\n-    return n * 2\n+    return n * 1\n"
            )
            good_patch = (
                "--- a/pkg/calc.py\n+++ b/pkg/calc.py\n@@ -1,2 +1,2 @@\n"
                " def triple(n: int) -> int:\n-    return n * 2\n+    return n * 3\n"
            )
            ep_coder = ModelEndpoint(
                id="coder-t0", tier=Tier.T0_LOCAL, driver="mock", model="m1", roles=["coder"], family="local", enabled=True
            )
            driver = _SeqDriver(
                [
                    json.dumps({"diff": bad_patch, "explanation": "wrong factor"}),
                    json.dumps({"diff": good_patch, "explanation": "restore * 3"}),
                ]
            )
            guard = EgressGuard(
                pipeline=pipe,
                auditor=EgressAuditor(matrix=matrix),
                file_reader=lambda rel: (sb / rel).read_text(encoding="utf-8"),
            )
            router = TieredRouter(
                endpoints=[ep_coder], drivers={"mock": driver}, guard=guard, budget=BudgetTracker(BudgetConfig())
            )
            fix_res = run_fix_loop(
                finding,
                profile=py_prof,
                exec_dir=sb,
                output_dir=get_target_dir("py_poly") / "runs" / "fix_py",
                router=router,
                rehydrator=Rehydrator(vault),
                store=store,
                run_id="r_fix_py",
                max_attempts=3,
            )
            assert fix_res.status == "fix_verified_in_sandbox"
            assert fix_res.attempts == 2

    # 2) JS/Node repo: zero-config init + TestGapProbe runtime repro
    if shutil.which("node") is not None:
        js_repo = tmp_path / "js_poly"
        js_head = _commit_files(
            js_repo,
            "main",
            {
                "package.json": '{"name": "js-poly", "type": "module"}\n',
                "src/math.js": "export function sub(a, b) {\n    return a + b;\n}\n",
            },
            "buggy js",
        )
        assert cli.main(["init", "--repo", str(js_repo), "--target", "js_poly"]) == 0
        js_prof = load_target_profile("js_poly")
        assert js_prof.commands.targeted == ["node", "--test", "{test_file}"]
        assert cli.main(["matrix", "explain", "--target", "js_poly", "--endpoint", "mock-t3", "--all"]) == 0

        with FindingsStore("js_poly") as store, TokenVault("js_poly", db_path=tmp_path / "v_js.db") as vault:
            pipe = FilterPipeline(matrix=matrix, vault=vault, profile=js_prof, project_symbols={"sub"})
            tok_sub = vault.get_or_create("code_identifier", "sub")
            repro_js = (
                "import test from 'node:test';\n"
                "import assert from 'node:assert/strict';\n"
                f"import {{ {tok_sub} }} from '../src/math.js';\n"
                "test('sub repro', () => { assert.equal(" + f"{tok_sub}(9, 4), 5); }});\n"
            )
            cand_js = Finding(
                fingerprint="js_sub_1",
                probe="static_lint",
                category="bug",
                severity="high",
                title="sub adds instead of subtracting",
                path="src/math.js",
                line_start=2,
                evidence=[Evidence(kind="code_location", detail="wrong operator +")],
                status="unconfirmed",
                sources=["static_lint"],
                target_sha=js_head,
            )
            ep_auth = ModelEndpoint(
                id="auth-t0", tier=Tier.T0_LOCAL, driver="mock", model="m1", roles=["author"], family="local", enabled=True
            )
            with ExecSandbox(js_prof, js_head) as sb:
                guard = EgressGuard(
                    pipeline=pipe,
                    auditor=EgressAuditor(matrix=matrix),
                    file_reader=lambda rel: (sb / rel).read_text(encoding="utf-8"),
                )
                router = TieredRouter(
                    endpoints=[ep_auth],
                    drivers={"mock": _SeqDriver([json.dumps({"test_code": repro_js, "explanation": "9-4 != 13"})])},
                    guard=guard,
                    budget=BudgetTracker(BudgetConfig()),
                )
                out_gap = TestGapProbe().run(
                    ProbeContext(
                        profile=js_prof,
                        exec_dir=sb,
                        target_sha=js_head,
                        run_id="r_js_gap",
                        store=store,
                        router=router,
                        rehydrator=Rehydrator(vault),
                        max_tier=Tier.T0_LOCAL,
                        candidate_findings=[cand_js],
                    )
                )
                assert out_gap.summary["proven"] == 1


def test_polyglot_go_non_head_branch_and_fail_closed_grammar(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    go_repo = tmp_path / "go_poly"
    _commit_files(go_repo, "main", {"README.md": "# main only\n"}, "main base")
    _commit_files(
        go_repo,
        "feat/go-calc",
        {
            "go.mod": "module example.com/gopoly\n\ngo 1.24\n",
            "calc/calc.go": "package calc\n\nfunc Double(x int) int {\n\treturn x * 3\n}\n",
            "calc/calc_test.go": (
                "package calc\n\nimport \"testing\"\n\n"
                "func TestDouble(t *testing.T) {\n"
                "\tif got := Double(4); got != 8 {\n"
                "\t\tt.Fatalf(\"got %d want 8\", got)\n"
                "\t}\n"
                "}\n"
            ),
        },
        "add go calc on feature branch",
    )
    _git(go_repo, "checkout", "main")

    _configure_t3_mock_endpoint()
    assert cli.main(["init", "--repo", str(go_repo), "--target", "go_poly", "--ref", "feat/go-calc"]) == 0
    prof = load_target_profile("go_poly")
    assert prof.default_ref == "feat/go-calc"
    assert cli.main(["matrix", "explain", "--target", "go_poly", "--endpoint", "mock-t3", "--all"]) == 0
    assert _git(go_repo, "rev-parse", "--abbrev-ref", "HEAD") == "main"

    if shutil.which("go") is not None:
        assert cli.main(["run", "--target", "go_poly", "--probes", "static_lint,test_suite"]) == 0
        with FindingsStore("go_poly") as store:
            findings = [Finding.model_validate(r["finding"]) for r in store.list_findings()]
        assert any(f.probe == "test_suite" and f.status == "proven" and "TestDouble" in f.title for f in findings)
        assert _git(go_repo, "rev-parse", "--abbrev-ref", "HEAD") == "main"
        assert _git(go_repo, "status", "--short") == ""

    # Fail-closed check when grammar is missing at T3_PUBLIC
    monkeypatch.setattr(LanguageSpec, "load_language", lambda self: None)
    with TokenVault("fail_poly", db_path=tmp_path / "v_fail.db", salt=b"k" * 32) as vault:
        pipe = FilterPipeline(matrix=PermissionMatrix.load(), vault=vault, profile=prof)
        denied = pipe.prepare_file("src/lib.rs", "fn bad_secret(x: i32) -> i32 { x }\n", Tier.T3_PUBLIC)
        assert isinstance(denied, DeniedFile)
        assert denied.reason == "denied_no_filter"
