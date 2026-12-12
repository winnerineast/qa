"""Offline tests for Phase 7 closed FixLoop (T3 rehydration, fail-closed tokens, guardrails)."""

from __future__ import annotations

import difflib
import json
from pathlib import Path
import subprocess
import sys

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
from testagent.privacy import EgressAuditor, EgressGuard, FilterPipeline, PermissionMatrix, Rehydrator, TokenVault
from testagent.sandbox import ExecSandbox
from testagent.store import FindingsStore


class _StaticCoderDriver:
    driver_name = "mock"

    def __init__(self, reply: str) -> None:
        self.reply = reply

    def invoke(self, endpoint: ModelEndpoint, task: ModelTask, api_key: str | None = None) -> ModelResult:
        return ModelResult(text=self.reply, endpoint_id=endpoint.id, tier=endpoint.tier, model=endpoint.model or "mock")


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout.strip()


def _init_buggy_repo(tmp_path: Path, *, guard_rc: int = 0) -> tuple[Path, str, TargetProfile, Finding]:
    repo = tmp_path / "fix_repo"
    (repo / "pkg").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)
    (repo / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "pkg" / "calc.py").write_text(
        "def compute_bonus(amount: int) -> int:\n    return amount\n",
        encoding="utf-8",
    )
    _git(repo, "init")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "config", "user.email", "t@example.com")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "buggy base")
    sha = _git(repo, "rev-parse", "HEAD")

    pytest_cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"]
    prof = TargetProfile(
        name="fix_demo",
        repo=str(repo),
        commands=CommandsConfig(
            full_suite=pytest_cmd,
            targeted=pytest_cmd,
            guardrails=[sys.executable, "-c", f"import sys; sys.exit({guard_rc})"],
        ),
    )

    repro_code = "from pkg.calc import compute_bonus\n\ndef test_repro():\n    assert compute_bonus(5) == 10\n"
    repro_patch = "".join(
        difflib.unified_diff([], repro_code.splitlines(keepends=True), fromfile="/dev/null", tofile="b/tests/test_repro_fix.py", n=0)
    )
    finding = Finding(
        fingerprint="fp_fix_1",
        probe="test_gap",
        category="bug",
        severity="high",
        title="compute_bonus must multiply by 2",
        path="pkg/calc.py",
        line_start=2,
        rule_id="bug",
        evidence=[Evidence(kind="repro_test", detail="5 != 10")],
        repro=Repro(command=[*pytest_cmd, "tests/test_repro_fix.py"], test_patch=repro_patch),
        status="proven",
        sources=["test_gap"],
        target_sha=sha,
    )
    return repo, sha, prof, finding


def test_fix_loop_rehydrates_t3_patch_verifies_repro_and_blocks_bad_cases(tmp_path: Path) -> None:
    repo, sha, prof, finding = _init_buggy_repo(tmp_path / "ok", guard_rc=0)
    ep = ModelEndpoint(id="coder-t3", tier=Tier.T3_PUBLIC, driver="mock", model="m", roles=["coder"], family="openai", enabled=True)
    matrix = PermissionMatrix.load()

    with FindingsStore("fix_demo") as store, TokenVault("fix_demo", db_path=tmp_path / "v1.db", salt=b"k" * 32) as vault:
        store.upsert_finding(finding, "r0")
        pipe = FilterPipeline(matrix=matrix, vault=vault, profile=prof, project_symbols={"compute_bonus", "amount"})
        # Build expected T3 pseudonyms cleanly via FilterPipeline on pkg/calc.py.
        prep = pipe.prepare_file("pkg/calc.py", (repo / "pkg" / "calc.py").read_text(encoding="utf-8"), Tier.T3_PUBLIC)
        assert not isinstance(prep, type(None))
        tok_path = prep.redacted_relpath  # type: ignore[union-attr]
        tok_fn = vault.get_or_create("code_identifier", "compute_bonus")
        tok_arg = vault.get_or_create("code_identifier", "amount")

        pseudonym_diff = (
            f"--- a/{tok_path}\n"
            f"+++ b/{tok_path}\n"
            "@@ -1,2 +1,2 @@\n"
            f" def {tok_fn}({tok_arg}: int) -> int:\n"
            f"-    return {tok_arg}\n"
            f"+    return {tok_arg} * 2\n"
        )

        with ExecSandbox(prof, sha) as sb:
            guard = EgressGuard(
                pipeline=pipe,
                auditor=EgressAuditor(matrix=matrix),
                file_reader=lambda r: (sb / r).read_text(encoding="utf-8"),
            )
            router = TieredRouter(
                endpoints=[ep],
                drivers={"mock": _StaticCoderDriver(json.dumps({"diff": pseudonym_diff, "explanation": "Multiply by 2"}))},
                guard=guard,
                budget=BudgetTracker(BudgetConfig()),
            )
            res_ok = run_fix_loop(
                finding,
                profile=prof,
                exec_dir=sb,
                output_dir=tmp_path / "out_ok",
                router=router,
                rehydrator=Rehydrator(vault),
                store=store,
                run_id="r_fix1",
                max_tier=Tier.T3_PUBLIC,
            )
            assert res_ok.status == "fix_verified_in_sandbox"
            assert res_ok.patch_path is not None and Path(res_ok.patch_path).is_file()
            restored_patch = Path(res_ok.patch_path).read_text(encoding="utf-8")
            assert "compute_bonus" in restored_patch
            assert "amount * 2" in restored_patch
            assert "ta_v_" not in restored_patch
            assert store.get_finding_row("fp_fix_1")["lifecycle"] == "fix_claimed"
            assert _git(sb, "status", "--porcelain") == ""

            # Unknown pseudonym token -> fail closed as unresolved_tokens, no patch written.
            bad_tok_diff = pseudonym_diff.replace(tok_arg, "ta_v_unknown99")
            router_bad = TieredRouter(
                endpoints=[ep],
                drivers={"mock": _StaticCoderDriver(json.dumps({"diff": bad_tok_diff}))},
                guard=guard,
                budget=BudgetTracker(BudgetConfig()),
            )
            res_tok = run_fix_loop(
                finding,
                profile=prof,
                exec_dir=sb,
                output_dir=tmp_path / "out_tok",
                router=router_bad,
                rehydrator=Rehydrator(vault),
                store=store,
                run_id="r_fix2",
                max_tier=Tier.T3_PUBLIC,
            )
            assert res_tok.status == "unresolved_tokens"
            assert res_tok.patch_path is None
            assert not (tmp_path / "out_tok").exists()

    # Failing guardrails must reject fix and leave no patch file.
    repo2, sha2, prof2, finding2 = _init_buggy_repo(tmp_path / "gr_fail", guard_rc=2)
    with FindingsStore("fix_demo2", db_path=tmp_path / "f2.db") as store2, TokenVault("fix_demo2", db_path=tmp_path / "v2.db", salt=b"m" * 32) as vault2:
        store2.upsert_finding(finding2, "r0")
        pipe2 = FilterPipeline(matrix=matrix, vault=vault2, profile=prof2)
        raw_diff = (
            "--- a/pkg/calc.py\n"
            "+++ b/pkg/calc.py\n"
            "@@ -1,2 +1,2 @@\n"
            " def compute_bonus(amount: int) -> int:\n"
            "-    return amount\n"
            "+    return amount * 2\n"
        )
        with ExecSandbox(prof2, sha2) as sb2:
            guard2 = EgressGuard(
                pipeline=pipe2,
                auditor=EgressAuditor(matrix=matrix),
                file_reader=lambda r: (sb2 / r).read_text(encoding="utf-8"),
            )
            router2 = TieredRouter(
                endpoints=[ep],
                drivers={"mock": _StaticCoderDriver(json.dumps({"diff": raw_diff}))},
                guard=guard2,
                budget=BudgetTracker(BudgetConfig()),
            )
            res_gr = run_fix_loop(
                finding2,
                profile=prof2,
                exec_dir=sb2,
                output_dir=tmp_path / "out_gr",
                router=router2,
                rehydrator=Rehydrator(vault2),
                store=store2,
                run_id="r_gr",
                max_tier=Tier.T3_PUBLIC,
            )
            assert res_gr.status == "guardrails_failed"
            assert res_gr.patch_path is None
            assert not (tmp_path / "out_gr").exists()


def test_fix_loop_retries_with_repro_context_and_failure_feedback(tmp_path: Path) -> None:
    repo, sha, prof, finding = _init_buggy_repo(tmp_path / "retry_ok", guard_rc=0)
    ep = ModelEndpoint(id="coder-t2", tier=Tier.T2_ENTERPRISE, driver="mock", model="m", roles=["coder"], family="anthropic", enabled=True)
    matrix = PermissionMatrix.load()
    bad_diff = (
        "--- a/pkg/calc.py\n"
        "+++ b/pkg/calc.py\n"
        "@@ -1,2 +1,2 @@\n"
        " def compute_bonus(amount: int) -> int:\n"
        "-    return amount\n"
        "+    return amount + 1\n"
    )
    good_diff = (
        "--- a/pkg/calc.py\n"
        "+++ b/pkg/calc.py\n"
        "@@ -1,2 +1,2 @@\n"
        " def compute_bonus(amount: int) -> int:\n"
        "-    return amount\n"
        "+    return amount * 2\n"
    )

    class _SequenceCoderDriver:
        driver_name = "mock"

        def __init__(self, replies: list[str]) -> None:
            self.replies = list(replies)
            self.prompts: list[str] = []

        def invoke(self, endpoint: ModelEndpoint, task: ModelTask, api_key: str | None = None) -> ModelResult:
            self.prompts.append(task.prompt)
            return ModelResult(
                text=self.replies.pop(0),
                endpoint_id=endpoint.id,
                tier=endpoint.tier,
                model=endpoint.model or "mock",
            )

    seq_driver = _SequenceCoderDriver(
        [
            json.dumps({"diff": bad_diff, "explanation": "Wrong addition"}),
            json.dumps({"diff": good_diff, "explanation": "Fixed multiplication"}),
        ]
    )
    with FindingsStore("fix_demo") as store, TokenVault("fix_demo", db_path=tmp_path / "vr.db", salt=b"r" * 32) as vault:
        store.upsert_finding(finding, "r0")
        pipe = FilterPipeline(matrix=matrix, vault=vault, profile=prof)
        with ExecSandbox(prof, sha) as sb:
            guard = EgressGuard(
                pipeline=pipe,
                auditor=EgressAuditor(matrix=matrix),
                file_reader=lambda r: (sb / r).read_text(encoding="utf-8"),
            )
            router = TieredRouter(
                endpoints=[ep],
                drivers={"mock": seq_driver},
                guard=guard,
                budget=BudgetTracker(BudgetConfig()),
            )
            res = run_fix_loop(
                finding,
                profile=prof,
                exec_dir=sb,
                output_dir=tmp_path / "out_retry",
                router=router,
                rehydrator=Rehydrator(vault),
                store=store,
                run_id="r_retry",
                min_tier=Tier.T2_ENTERPRISE,
                max_tier=Tier.T2_ENTERPRISE,
                max_attempts=3,
            )
            assert res.status == "fix_verified_in_sandbox"
            assert res.attempts == 2
            assert len(seq_driver.prompts) == 2
            assert "assert compute_bonus(5) == 10" in seq_driver.prompts[0]
            assert "Attempt 1: repro failed" in seq_driver.prompts[1]
            assert _git(sb, "status", "--porcelain") == ""
