"""Tests for ClaimVerifierProbe (C1-C4), report summary, and CLI verify-claims."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

import pytest

from testagent.cli import main as cli_main
from testagent.contracts import CommandsConfig, TargetProfile
from testagent.paths import get_testagent_home
from testagent.probes import ClaimVerifierProbe, ProbeContext
from testagent.sandbox import ExecSandbox
from testagent.store import FindingsStore


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)
    return proc.stdout.strip()


def _commit(repo: Path, msg: str) -> str:
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", msg)
    return _git(repo, "rev-parse", "HEAD")


def _write_tracker(repo: Path, rows: list[str]) -> None:
    header = [
        "| # | Task | Priority | Milestone Gate | Who | Status |",
        "|---|---|---|---|---|---|",
    ]
    (repo / "action_tracking.md").write_text("\n".join(header + rows) + "\n", encoding="utf-8")


def _init_repo(tmp_path: Path) -> tuple[Path, str, str]:
    repo = tmp_path / "oa_sim"
    (repo / "pkg").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)
    (repo / "docs" / "tasks").mkdir(parents=True)
    (repo / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "pkg" / "calc.py").write_text("def double(x: int) -> int:\n    return 0\n", encoding="utf-8")
    (repo / "pkg" / "weak.py").write_text("def flag() -> bool:\n    return False\n", encoding="utf-8")
    (repo / "pkg" / "reworked.py").write_text("def compute(x: int) -> int:\n    return x\n", encoding="utf-8")
    (repo / "pkg" / "multi.py").write_text("def step_a(x: int) -> int:\n    return 0\n", encoding="utf-8")
    _git(repo, "init")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "config", "user.email", "test@example.com")
    _commit(repo, "base")

    # Commit A (ACT-1): valid impl + real assertion test -> evidence_supports.
    (repo / "pkg" / "calc.py").write_text("def double(x: int) -> int:\n    return x * 2\n", encoding="utf-8")
    (repo / "tests" / "test_act1.py").write_text(
        "from pkg.calc import double\n\ndef test_double():\n    assert double(3) == 6\n",
        encoding="utf-8",
    )
    (repo / "docs" / "tasks" / "ACT-1.md").write_text("# ACT-1\n", encoding="utf-8")
    sha1 = _commit(repo, "ACT-1")[:7]

    # Commit B (ACT-2): tautological test that passes even after reverting prod -> evidence_contradicts.
    (repo / "pkg" / "weak.py").write_text("def flag() -> bool:\n    return True\n", encoding="utf-8")
    (repo / "tests" / "test_act2.py").write_text(
        "def test_tautology():\n    assert True\n",
        encoding="utf-8",
    )
    (repo / "docs" / "tasks" / "ACT-2.md").write_text("# ACT-2\n", encoding="utf-8")
    sha2 = _commit(repo, "ACT-2")[:7]

    # Commit C (ACT-4): valid change that is heavily rewritten in Commit D -> revert conflict -> inconclusive.
    (repo / "pkg" / "reworked.py").write_text("def compute(x: int) -> int:\n    return x + 10\n", encoding="utf-8")
    (repo / "tests" / "test_act4.py").write_text(
        "from pkg.reworked import compute\n\ndef test_compute():\n    assert compute(1) >= 10\n",
        encoding="utf-8",
    )
    (repo / "docs" / "tasks" / "ACT-4.md").write_text("# ACT-4\n", encoding="utf-8")
    sha4 = _commit(repo, "ACT-4")[:7]

    (repo / "pkg" / "reworked.py").write_text(
        "def compute(x: int) -> int:\n    base = x + 10\n    return base * 2\n",
        encoding="utf-8",
    )
    _commit(repo, "later refactor on reworked.py")

    # Commit E+F (ACT-5): two sequential commits using short SHAs -> multi-commit revert must pass.
    (repo / "pkg" / "multi.py").write_text("def step_a(x: int) -> int:\n    return x + 1\n", encoding="utf-8")
    sha5a = _commit(repo, "ACT-5 part 1")[:7]
    (repo / "pkg" / "multi.py").write_text("def step_a(x: int) -> int:\n    return x + 2\n", encoding="utf-8")
    (repo / "tests" / "test_act5.py").write_text(
        "from pkg.multi import step_a\n\ndef test_multi():\n    assert step_a(3) == 5\n",
        encoding="utf-8",
    )
    (repo / "docs" / "tasks" / "ACT-5.md").write_text("# ACT-5\n", encoding="utf-8")
    sha5b = _commit(repo, "ACT-5 part 2")[:7]

    # Commit G: tracker declaring ACT-1..ACT-5.
    _write_tracker(
        repo,
        [
            f"| ACT-1 | **Double (`docs/tasks/ACT-1.md`, `pkg/calc.py`, `tests/test_act1.py`, `{sha1}`)**: ok | High | M1 | Dev | **Unverified** |",
            f"| ACT-2 | **Weak (`docs/tasks/ACT-2.md`, `pkg/weak.py`, `tests/test_act2.py`, `{sha2}`)**: ok | High | M1 | Dev | **Unverified** |",
            "| ACT-3 | **Bad SHA (`docs/tasks/ACT-1.md`, `pkg/calc.py`, `tests/test_act1.py`, `deadbeef`)**: ok | High | M1 | Dev | **Unverified** |",
            f"| ACT-4 | **Conflict (`docs/tasks/ACT-4.md`, `pkg/reworked.py`, `tests/test_act4.py`, `{sha4}`)**: ok | High | M1 | Dev | **Unverified** |",
            f"| ACT-5 | **Multi (`docs/tasks/ACT-5.md`, `pkg/multi.py`, `tests/test_act5.py`, `{sha5a}`, `{sha5b}`)**: ok | High | M1 | Dev | **Unverified** |",
        ],
    )
    head = _commit(repo, "update tracker")
    return repo, head, f"{sha1}/{sha2}/{sha4}"


def test_claim_verifier_c1_through_c4_and_cli_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, head, _ = _init_repo(tmp_path)
    status_before = _git(repo, "status", "--porcelain")

    pytest_cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"]
    prof = TargetProfile(
        name="oa_sim",
        repo=str(repo),
        convention="ontologyagent",
        commands=CommandsConfig(full_suite=pytest_cmd, targeted=pytest_cmd),
    )

    with FindingsStore("oa_sim") as store:
        with ExecSandbox(prof, head) as sb:
            out = ClaimVerifierProbe().run(
                ProbeContext(profile=prof, exec_dir=sb, target_sha=head, run_id="r_vc", store=store)
            )
            assert out.status == "ok"
            by_id = {c["claim_id"]: c for c in out.summary["claims"]}

            assert by_id["ACT-1"]["verdict"] == "evidence_supports"
            assert by_id["ACT-1"]["c1_git"] == "pass"
            assert by_id["ACT-1"]["c3_tests"] == "pass"
            assert by_id["ACT-1"]["c4_revert"] == "pass"

            assert by_id["ACT-2"]["verdict"] == "evidence_contradicts"
            assert by_id["ACT-2"]["c3_tests"] == "pass"
            assert by_id["ACT-2"]["c4_revert"] == "fail"
            assert "tests_passed_after_prod_revert" in by_id["ACT-2"]["notes"]

            assert by_id["ACT-3"]["verdict"] == "evidence_contradicts"
            assert by_id["ACT-3"]["c1_git"] == "fail"

            assert by_id["ACT-4"]["verdict"] == "inconclusive"
            assert by_id["ACT-4"]["c4_revert"] == "inconclusive"
            assert any(n.startswith("revert_patch_conflict_with_head") for n in by_id["ACT-4"]["notes"])

            assert by_id["ACT-5"]["verdict"] == "evidence_supports"
            assert by_id["ACT-5"]["c4_revert"] == "pass"

            # Findings recorded only for contradictions, never emitting "Verified".
            assert {f.symbol for f in out.findings} == {"ACT-2", "ACT-3"}
            assert all(f.category == "claim_mismatch" and f.status == "proven" for f in out.findings)

            # Sandbox restored cleanly back to HEAD after C4 revert replays.
            assert _git(sb, "status", "--porcelain") == ""

    # Verify CLI `verify-claims --target ... --item ACT-1` + report generation without mutating target repo.
    prof_path = tmp_path / "oa_sim.toml"
    prof_path.write_text(
        "\n".join(
            [
                'name = "oa_sim"',
                f'repo = "{repo.as_posix()}"',
                'convention = "ontologyagent"',
                "[commands]",
                f"full_suite = {json.dumps(pytest_cmd)}",
                f"targeted = {json.dumps(pytest_cmd)}",
            ]
        ),
        encoding="utf-8",
    )

    rc = cli_main(["verify-claims", "--target", str(prof_path), "--item", "ACT-1"])
    assert rc == 0

    runs_dir = get_testagent_home() / "oa_sim" / "runs"
    report_md = next(runs_dir.glob("*/report.md")).read_text(encoding="utf-8")
    assert "## Claim Verification Summary" in report_md
    assert "evidence_supports" in report_md
    assert "`Verified`" not in report_md
    assert _git(repo, "rev-parse", "HEAD") == head
    assert _git(repo, "status", "--porcelain") == status_before
