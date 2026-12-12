"""Offline tests for v0.9 A2 dual-mode rules, layer/owner enforcement, init-rules, and entropy gate."""

from __future__ import annotations

from pathlib import Path
import subprocess

from pydantic import ValidationError
import pytest

from testagent import cli
from testagent.arch import load_effective_arch_config
from testagent.config import render_profile_toml
from testagent.contracts import CommandsConfig, TargetProfile
from testagent.paths import get_target_dir
from testagent.probes import PROBE_REGISTRY, ProbeContext
from testagent.store import FindingsStore


def _init_repo(repo: Path, files: dict[str, str]) -> str:
    for rel, txt in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(txt, encoding="utf-8")
    if not (repo / ".git").exists():
        subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.name", "Tester"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "--allow-empty", "-m", "commit"], check=True, capture_output=True)
    return subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def _write_profile(name: str, repo: Path) -> TargetProfile:
    prof = TargetProfile(
        name=name,
        repo=str(repo),
        commands=CommandsConfig(full_suite=["pytest", "-q"], targeted=["pytest", "-q"]),
    )
    tdir = get_target_dir(name)
    tdir.mkdir(parents=True, exist_ok=True)
    (tdir / "profile.toml").write_text(render_profile_toml(prof), encoding="utf-8")
    return prof


def test_dual_mode_arch_rules_forbid_allow_canonical_and_unknown_key_fail_closed(tmp_path: Path) -> None:
    repo = tmp_path / "layered_repo"
    sha = _init_repo(
        repo,
        {
            "domain/model.py": "class Order:\n    pass\n",
            "infra/db.py": (
                "from domain.model import Order\n"
                "class DbRepo:\n    def save(self, o: Order):\n        return o\n"
            ),
            "ui/view.py": (
                "from infra.db import DbRepo\n"
                "def render():\n    return DbRepo()\n"
            ),
            "app/alt_auth.py": (
                "from ui.view import render\n"
                "def verify_auth_token(tok):\n    return tok == 'x'\n"
            ),
            "testagent.arch.toml": (
                "max_cycles = 0\n"
                "entropy_budget_delta = 0\n"
                "[[layers]]\n"
                'name = "domain"\n'
                'globs = ["domain/**"]\n'
                'allow_imports_from = []\n'
                "[[layers]]\n"
                'name = "infra"\n'
                'globs = ["infra/**"]\n'
                'allow_imports_from = ["domain"]\n'
                "[[layers]]\n"
                'name = "ui"\n'
                'globs = ["ui/**"]\n'
                'forbid_imports_from = ["infra"]\n'
                "[[canonical_owners]]\n"
                'concept = "auth"\n'
                'owner_globs = ["domain/**"]\n'
                'symbol_patterns = ["verify_auth_token"]\n'
            ),
        },
    )
    prof = _write_profile("layered", repo)
    cfg, loaded_path = load_effective_arch_config(prof, repo)
    assert loaded_path == repo / "testagent.arch.toml"
    assert len(cfg.layers) == 3

    with FindingsStore(prof.name) as store:
        out = PROBE_REGISTRY["arch_audit"].run(
            ProbeContext(profile=prof, exec_dir=repo, target_sha=sha, run_id="r_layer", store=store)
        )
    layer_viols = [f for f in out.findings if f.rule_id == "arch_layer_violation"]
    owner_viols = [f for f in out.findings if f.rule_id == "arch_ssot_drift"]
    assert any(f.path == "ui/view.py" for f in layer_viols)
    assert any(f.path == "app/alt_auth.py" for f in owner_viols)

    # Fail-closed unknown key in testagent.arch.toml
    (repo / "testagent.arch.toml").write_text('unknown_arch_key = 123\n', encoding="utf-8")
    with pytest.raises(ValidationError):
        load_effective_arch_config(prof, repo)


def test_entropy_baseline_regression_gate_and_init_rules_zero_write(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "gate_repo"
    _init_repo(
        repo,
        {
            "domain/core.py": "def calc(x):\n    return x + 1\n",
            "api/handler.py": "from domain.core import calc\ndef handle(x):\n    return calc(x)\n",
            "main.py": "from api.handler import handle\nif __name__ == '__main__':\n    handle(1)\n",
            "testagent.arch.toml": (
                "entropy_budget_delta = 0\n"
                "[[layers]]\n"
                'name = "domain"\n'
                'globs = ["domain/**"]\n'
                'forbid_imports_from = ["api"]\n'
                "[[layers]]\n"
                'name = "api"\n'
                'globs = ["api/**"]\n'
                'allow_imports_from = ["domain"]\n'
            ),
        },
    )
    _write_profile("gate_target", repo)

    # 1. Baseline run: clean (exit 0)
    rc1 = cli.main(["run", "--target", "gate_target", "--probes", "arch_audit", "--fail-on", "high"])
    capsys.readouterr()
    assert rc1 == 0

    # 2. Commit 2 adds forbidden reverse import domain -> api -> fails diff-only gate!
    _init_repo(
        repo,
        {
            "domain/core.py": "from api.handler import handle\ndef calc(x):\n    return x + 1\n",
        },
    )
    rc2 = cli.main(
        ["run", "--target", "gate_target", "--probes", "arch_audit", "--diff-only", "--fail-on", "high"]
    )
    out2 = capsys.readouterr().out
    assert rc2 == 1
    assert "'entropy_delta':" in out2
    with FindingsStore("gate_target") as store:
        assert any(row["finding"]["rule_id"] == "arch_entropy_regression" for row in store.list_findings())

    # 3. Commit 3 removes the violation -> gate returns to pass (0)
    _init_repo(
        repo,
        {
            "domain/core.py": "def calc(x):\n    return x + 1\n",
        },
    )
    rc3 = cli.main(["run", "--target", "gate_target", "--probes", "arch_audit", "--fail-on", "high"])
    capsys.readouterr()
    assert rc3 == 0

    # 4. init-rules stdout does not touch target repo
    rc_rules = cli.main(["arch", "init-rules", "--target", "gate_target"])
    rules_out = capsys.readouterr().out
    assert rc_rules == 0
    assert "[[layers]]" in rules_out
    assert subprocess.run(
        ["git", "-C", str(repo), "status", "--porcelain"], capture_output=True, text=True, check=True
    ).stdout == ""
