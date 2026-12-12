"""Tests for bundled example configs, ontologyagent profile, and read-only repo_reader."""

from __future__ import annotations

from pathlib import Path

import pytest

from testagent.config import load_models_config, load_target_profile
from testagent.contracts import Tier
from testagent.paths import get_default_models_example_path
from testagent.privacy import PermissionMatrix
from testagent.repo_reader import run_readonly_git


def test_bundled_configs_and_matrix_validate() -> None:
    endpoints = load_models_config(get_default_models_example_path())
    by_id = {ep.id: ep for ep in endpoints}
    assert by_id["claude-cli"].tier == Tier.T2_ENTERPRISE
    assert by_id["trusted-liling"].tier == Tier.T1_TRUSTED_HOST
    assert by_id["trusted-liling"].enabled is False
    assert by_id["ica-chat"].enabled is False
    assert by_id["gh-models"].enabled is False

    prof = load_target_profile("ontologyagent")
    assert prof.name == "ontologyagent"
    mat = PermissionMatrix.load(overrides=prof.matrix_overrides)
    assert len(mat.matrix_hash) == 16


def test_repo_reader_rejects_write_git_commands(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="Disallowed git subcommand"):
        run_readonly_git(tmp_path, "commit", ["-m", "bad"])
    with pytest.raises(ValueError, match="Disallowed git subcommand"):
        run_readonly_git(tmp_path, "worktree", ["add", "x"])
