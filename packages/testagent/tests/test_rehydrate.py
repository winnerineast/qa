"""Tests for patch rehydration, git apply verification, unresolved tokens, and new symbols."""

from __future__ import annotations

from pathlib import Path
import subprocess

import pytest

from testagent.contracts import CommandsConfig, TargetProfile, Tier, UnresolvedTokens
from testagent.privacy.filters import build_python_project_symbols
from testagent.privacy.matrix import PermissionMatrix
from testagent.privacy.pipeline import DeniedFile, FilterPipeline
from testagent.privacy.rehydrate import Rehydrator
from testagent.privacy.vault import TokenVault


def test_patch_rehydrates_and_applies_in_git_repo(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    orig = (
        "def add_one(num_val):\n"
        "    return num_val + 2\n"
    )
    (repo / "pkg" / "math_ops.py").write_text(orig, encoding="utf-8")
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

    prof = TargetProfile(
        name="demo",
        repo=str(repo),
        commands=CommandsConfig(full_suite=["pytest"], targeted=["pytest"]),
    )
    syms = build_python_project_symbols({"pkg/math_ops.py": orig})
    with TokenVault("demo", db_path=tmp_path / "v.db", salt=b"x" * 32) as vault:
        pipe = FilterPipeline(matrix=PermissionMatrix.load(), vault=vault, profile=prof, project_symbols=syms, wordlist_terms=[])
        prep = pipe.prepare_file("pkg/math_ops.py", orig, Tier.T3_PUBLIC)
        assert not isinstance(prep, DeniedFile)

        lines = prep.text.splitlines()
        # Simulate model fixing `+ 2` -> `+ 1` and introducing `helper_offset`
        token_patch = (
            f"--- a/{prep.redacted_relpath}\n"
            f"+++ b/{prep.redacted_relpath}\n"
            "@@ -1,2 +1,3 @@\n"
            f" {lines[0]}\n"
            f"-{lines[1]}\n"
            f"+    helper_offset = 1\n"
            f"+    return {vault.get_or_create('code_identifier', 'num_val')} + helper_offset\n"
        )
        reh = Rehydrator(vault)
        res = reh.patch(token_patch, original_files={"pkg/math_ops.py": orig})
        assert "helper_offset" in res.new_symbols
        assert "pkg/math_ops.py" in res.diff

        patch_file = tmp_path / "fix.patch"
        patch_file.write_text(res.diff, encoding="utf-8")
        chk = subprocess.run(["git", "apply", "--check", str(patch_file)], cwd=repo, capture_output=True, text=True)
        assert chk.returncode == 0, chk.stderr

        # Unresolved token raises UnresolvedTokens
        bad_patch = token_patch.replace("helper_offset", "ta_v_zzzzzz")
        with pytest.raises(UnresolvedTokens) as exc_info:
            reh.patch(bad_patch, original_files={"pkg/math_ops.py": orig})
        assert "ta_v_zzzzzz" in exc_info.value.tokens
