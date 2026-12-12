"""Tests for strict TOML config loading and endpoint/profile validation."""

from __future__ import annotations

from pathlib import Path
import subprocess
import tomllib

from pydantic import ValidationError
import pytest

from testagent import cli
from testagent.config import detect_repo_profile, load_models_config, load_target_profile, render_profile_toml
from testagent.contracts import TargetProfile, Tier
from testagent.paths import get_profile_path, get_testagent_home


def test_models_config_parses_and_rejects_unknown_key(tmp_path: Path) -> None:
    cfg = tmp_path / "m.toml"
    cfg.write_text(
        '[[endpoint]]\n'
        'id = "local-gemma"\n'
        'tier = "T0_LOCAL"\n'
        'driver = "ollama"\n'
        'model = "gemma4:e4b"\n'
        'base_url = "http://localhost:11434"\n'
        'roles = ["review", "judge"]\n'
        'family = "local"\n',
        encoding="utf-8",
    )
    endpoints = load_models_config(cfg)
    assert len(endpoints) == 1
    assert endpoints[0].tier == Tier.T0_LOCAL

    bad = tmp_path / "bad.toml"
    bad.write_text(cfg.read_text(encoding="utf-8") + 'surprise = "nope"\n', encoding="utf-8")
    with pytest.raises(ValidationError):
        load_models_config(bad)


def test_t1_plain_http_to_non_private_host_raises(tmp_path: Path) -> None:
    cfg = tmp_path / "bad_http.toml"
    cfg.write_text(
        '[[endpoint]]\n'
        'id = "trusted-remote"\n'
        'tier = "T1_TRUSTED_HOST"\n'
        'driver = "ollama"\n'
        'model = "gemma4:e4b"\n'
        'base_url = "http://remote.example.com:11434"\n'
        'roles = ["review"]\n'
        'family = "trusted"\n',
        encoding="utf-8",
    )
    with pytest.raises(ValidationError):
        load_models_config(cfg)


def test_target_profile_rejects_unknown_key(tmp_path: Path) -> None:
    prof = tmp_path / "prof.toml"
    prof.write_text(
        'name = "demo"\n'
        'repo = "C:/dev/demo"\n'
        'unknown_flag = true\n'
        '[commands]\n'
        'full_suite = ["pytest"]\n'
        'targeted = ["pytest"]\n',
        encoding="utf-8",
    )
    with pytest.raises(ValidationError):
        load_target_profile(prof)


def _git_init_branch(repo: Path, branch: str, files: dict[str, str]) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True, capture_output=True)
    (repo / "README.md").write_text("# base\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "README.md"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "base"], check=True, capture_output=True)
    if branch != "main":
        subprocess.run(["git", "-C", str(repo), "checkout", "-b", branch], check=True, capture_output=True)
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "stack files"], check=True, capture_output=True)
    if branch != "main":
        subprocess.run(["git", "-C", str(repo), "checkout", "main"], check=True, capture_output=True)


def test_detect_repo_profile_go_on_non_head_ref_and_toml_roundtrip(tmp_path: Path) -> None:
    repo = tmp_path / "rm_repo"
    _git_init_branch(
        repo,
        "feat/go-work",
        {
            "go.mod": "module example.com/rm\ngo 1.24\n",
            "pkg/calc.go": "package pkg\nfunc Add(a, b int) int { return a + b }\n",
        },
    )
    prof, stack = detect_repo_profile(repo, name="rm_demo", ref="feat/go-work")
    assert stack == "go"
    assert prof.name == "rm_demo"
    assert prof.default_ref == "feat/go-work"
    assert prof.commands.lint_diagnostics == ["go", "vet", "./..."]
    assert prof.commands.syntax_check == ["go", "build", "./..."]
    assert prof.commands.full_suite == ["go", "test", "-json", "./..."]
    assert prof.commands.targeted == ["go", "test", "-json", "-count=1", "-run", "^{test_name}$", "{pkg}"]

    rendered = render_profile_toml(prof)
    reloaded = TargetProfile.model_validate(tomllib.loads(rendered))
    assert reloaded == prof


def test_detect_repo_profile_python_and_typescript(tmp_path: Path) -> None:
    py_repo = tmp_path / "py_app"
    _git_init_branch(py_repo, "main", {"pyproject.toml": "[project]\nname='x'\n", "app.py": "x = 1\n"})
    py_prof, py_stack = detect_repo_profile(py_repo)
    assert py_stack == "python"
    assert py_prof.commands.targeted == ["pytest", "-q", "{test_file}"]

    ts_repo = tmp_path / "ts_app"
    _git_init_branch(
        ts_repo,
        "main",
        {
            "package.json": '{"devDependencies": {"typescript": "^5.0.0", "vitest": "^2.0.0", "eslint": "^9.0.0"}}',
            "tsconfig.json": "{}",
            "src/index.ts": "export const ok = true;\n",
        },
    )
    ts_prof, ts_stack = detect_repo_profile(ts_repo)
    assert ts_stack == "typescript"
    assert ts_prof.commands.syntax_check == ["npx", "--no-install", "tsc", "--noEmit"]
    assert ts_prof.commands.lint_diagnostics == ["npx", "--no-install", "eslint", "--format", "unix", "."]
    assert "vitest" in " ".join(ts_prof.commands.full_suite)


def test_cli_init_auto_detects_js_and_resolves_local_profile(tmp_path: Path) -> None:
    repo = tmp_path / "js_demo"
    _git_init_branch(
        repo,
        "main",
        {
            "package.json": '{"name": "js-demo", "type": "module"}',
            "src/app.js": "export function mul(a, b) { return a + b; }\n",
        },
    )
    rc = cli.main(["init", "--repo", str(repo), "--target", "jsdemo"])
    assert rc == 0
    expected_path = get_testagent_home() / "jsdemo" / "profile.toml"
    assert expected_path.is_file()
    assert get_profile_path("jsdemo") == expected_path
    loaded = load_target_profile("jsdemo")
    assert loaded.name == "jsdemo"
    assert loaded.commands.targeted == ["node", "--test", "{test_file}"]
