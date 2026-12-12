"""Offline tests for v0.9 A3 ArchAdvisorProbe, RefactorTask pool, and sandbox verifier."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess

import pytest

from testagent import cli
from testagent.arch import load_latest_refactor_plan, verify_refactor_in_sandbox
from testagent.config import render_profile_toml
from testagent.contracts import CommandsConfig, ModelEndpoint, TargetProfile, Tier
from testagent.gateway import BudgetTracker, TieredRouter
from testagent.gateway.drivers.mock import SpyDriver
from testagent.paths import get_target_dir, get_vault_db_path
from testagent.privacy import EgressAuditor, EgressGuard, FilterPipeline, PermissionMatrix, Rehydrator, TokenVault
from testagent.probes import PROBE_REGISTRY, ProbeContext
from testagent.repo_reader import build_project_symbols_from_repo
from testagent.store import FindingsStore


def _commit_files(repo: Path, files: dict[str, str], msg: str, *, delete: list[str] = ()) -> str:
    for rel in delete:
        p = repo / rel
        if p.exists():
            p.unlink()
    for rel, txt in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(txt, encoding="utf-8")
    if not (repo / ".git").exists():
        subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.name", "Tester"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "--allow-empty", "-m", msg], check=True, capture_output=True)
    return subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()


def _save_prof(name: str, repo: Path) -> TargetProfile:
    prof = TargetProfile(
        name=name,
        repo=str(repo),
        commands=CommandsConfig(full_suite=["pytest", "-q"], targeted=["pytest", "-q"]),
    )
    tdir = get_target_dir(name)
    tdir.mkdir(parents=True, exist_ok=True)
    (tdir / "profile.toml").write_text(render_profile_toml(prof), encoding="utf-8")
    return prof


def test_arch_advisor_skipped_without_router_and_corroborated_with_mock_router(tmp_path: Path) -> None:
    repo = tmp_path / "adv_repo"
    sha = _commit_files(
        repo,
        {
            "pkg/service.py": "def compute(x):\n    return x * 2\n",
            "pkg/shallow_facade.py": "from pkg.service import compute\ndef wrap(x):\n    return compute(x)\n",
            "pkg/caller.py": "from pkg.shallow_facade import wrap\ndef run():\n    return wrap(5)\n",
            "tests/test_service.py": "from pkg.caller import run\ndef test_run():\n    assert run() == 10\n",
        },
        "init",
    )
    prof = _save_prof("adv_target", repo)

    with FindingsStore(prof.name) as store:
        ctx_no = ProbeContext(profile=prof, exec_dir=repo, target_sha=sha, run_id="r_no", store=store)
        skipped = PROBE_REGISTRY["arch_advisor"].run(ctx_no)
        assert skipped.status == "skipped_by_policy"
        assert skipped.summary["reason"] == "no_router"

        audit_out = PROBE_REGISTRY["arch_audit"].run(
            ProbeContext(profile=prof, exec_dir=repo, target_sha=sha, run_id="r_audit", store=store)
        )

    matrix = PermissionMatrix.load()
    ep = ModelEndpoint(
        id="mock-t0",
        tier=Tier.T0_LOCAL,
        driver="mock",
        model="mock-arch",
        roles=["review"],
        family="mock",
    )
    mock_resp = json.dumps(
        {
            "advice": [
                {
                    "rule_id": "arch_deletion_candidate",
                    "severity": "medium",
                    "modules": ["pkg/shallow_facade.py"],
                    "title": "Delete pure pass-through wrapper pkg/shallow_facade.py",
                    "rationale": "Deletion Test fails: callers can import compute directly without wrapping.",
                    "recommended_option": "Update pkg/caller.py to import compute from pkg/service.py and delete pkg/shallow_facade.py.",
                    "needs_human_decision": False,
                },
                {
                    "rule_id": "arch_semantic_duplicate",
                    "severity": "low",
                    "modules": ["pkg/does_not_exist.py"],
                    "title": "Unanchored suggestion",
                    "rationale": "Hallucinated module check.",
                    "recommended_option": "Ignore.",
                    "needs_human_decision": False,
                },
            ]
        }
    )

    with FindingsStore(prof.name) as store, TokenVault(prof.name, db_path=get_vault_db_path(prof.name)) as vault:
        proj_syms = build_project_symbols_from_repo(repo, prof, rev=sha)
        pipe = FilterPipeline(matrix=matrix, vault=vault, profile=prof, project_symbols=proj_syms)
        auditor = EgressAuditor(matrix=matrix, wordlist_terms=[], presidio_model=prof.presidio_model)
        guard = EgressGuard(
            pipeline=pipe,
            auditor=auditor,
            file_reader=lambda rel: (repo / rel).read_text(encoding="utf-8"),
            ledger=store,
            run_id="r_adv",
        )
        router = TieredRouter(
            endpoints=[ep],
            drivers={"mock": SpyDriver(reply=mock_resp)},
            guard=guard,
            budget=BudgetTracker(prof.budget),
            store=store,
            run_id="r_adv",
        )
        ctx = ProbeContext(
            profile=prof,
            exec_dir=repo,
            target_sha=sha,
            run_id="r_adv",
            store=store,
            router=router,
            rehydrator=Rehydrator(vault),
            candidate_findings=audit_out.findings,
        )
        out = PROBE_REGISTRY["arch_advisor"].run(ctx)

    assert out.status == "ok"
    assert len(out.findings) == 2
    by_rule = {f.path: f for f in out.findings}
    assert by_rule["pkg/shallow_facade.py"].status == "corroborated"
    assert by_rule["pkg/does_not_exist.py"].status == "unconfirmed"

    tasks = load_latest_refactor_plan(prof.name)
    assert tasks
    shallow_tasks = [t for t in tasks if "pkg/shallow_facade.py" in t.target_modules]
    assert shallow_tasks
    assert "pkg/caller.py" in shallow_tasks[0].callers
    assert "tests/test_service.py" in shallow_tasks[0].baseline_tests


def test_verify_refactor_in_sandbox_and_cli_plan(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = tmp_path / "ref_repo"
    sha1 = _commit_files(
        repo,
        {
            "pkg/a.py": "from pkg.b import b_fn\ndef a_fn():\n    return b_fn()\n",
            "pkg/b.py": "from pkg.a import a_fn\ndef b_fn():\n    return 1\n",
            "pkg/legacy_shim.py": "from pkg.b import b_fn\ndef old_api():\n    return b_fn()\n",
            "pkg/app.py": "from pkg.legacy_shim import old_api\nif __name__ == '__main__':\n    old_api()\n",
        },
        "v1 cycle and legacy shim",
    )
    prof = _save_prof("ref_target", repo)

    # Record baseline at sha1
    with FindingsStore(prof.name) as store:
        PROBE_REGISTRY["arch_audit"].run(
            ProbeContext(profile=prof, exec_dir=repo, target_sha=sha1, run_id="r_base", store=store)
        )

    assert cli.main(["arch", "plan", "--target", prof.name]) == 0
    plan_out = capsys.readouterr().out
    assert "Refactor Task Pool" in plan_out

    # Fail when legacy_shim.py has NOT been deleted yet
    fail_res = verify_refactor_in_sandbox(prof, sha=sha1, expect_deleted=["pkg/legacy_shim.py"], run_tests=False)
    assert fail_res["passed"] is False
    assert fail_res["deleted_verified"] is False
    assert "pkg/legacy_shim.py" in fail_res["still_existing"]
    assert "pkg/app.py" in fail_res["residual_importers"]["pkg/legacy_shim.py"]

    # Commit 2: break cycle & migrate caller & delete legacy_shim.py
    sha2 = _commit_files(
        repo,
        {
            "pkg/a.py": "from pkg.b import b_fn\ndef a_fn():\n    return b_fn()\n",
            "pkg/b.py": "def b_fn():\n    return 1\n",
            "pkg/app.py": "from pkg.a import a_fn\nfrom pkg.b import b_fn\nif __name__ == '__main__':\n    a_fn(); b_fn()\n",
        },
        "v2 clean",
        delete=["pkg/legacy_shim.py"],
    )

    rc = cli.main(
        [
            "arch",
            "verify-refactor",
            "--target",
            prof.name,
            "--sha",
            sha2,
            "--expect-deleted",
            "pkg/legacy_shim.py",
            "--skip-tests",
        ]
    )
    v_out = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert v_out["passed"] is True
    assert v_out["deleted_verified"] is True
    assert v_out["entropy_delta"] < 0
    assert v_out["cycle_count"] == 0
