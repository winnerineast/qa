"""Tests that Presidio initialization failure fails closed above T1 and leaves T0 working."""

from __future__ import annotations

from pathlib import Path

import pytest

from testagent.contracts import CommandsConfig, PresidioUnavailable, TargetProfile, Tier
from testagent.privacy.filters import PresidioFilter, build_python_project_symbols
from testagent.privacy.matrix import PermissionMatrix
from testagent.privacy.pipeline import DeniedFile, FilterPipeline
from testagent.privacy.vault import TokenVault


def test_presidio_unavailable_fails_closed_at_t2_and_passes_at_t0(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken_loader(model_name: str = "en_core_web_lg"):
        raise PresidioUnavailable("spaCy model missing")

    monkeypatch.setattr("testagent.privacy.filters.presidio_filter.get_presidio_analyzer", broken_loader)

    src = 'def greet():\n    # Jordan Example\n    return "ok"\n'
    prof = TargetProfile(
        name="demo",
        repo=str(tmp_path),
        commands=CommandsConfig(full_suite=["pytest"], targeted=["pytest"]),
    )
    syms = build_python_project_symbols({"a.py": src})
    with TokenVault("demo", db_path=tmp_path / "v.db", salt=b"k" * 32) as vault:
        pipe = FilterPipeline(matrix=PermissionMatrix.load(), vault=vault, profile=prof, project_symbols=syms, wordlist_terms=[])
        res_t2 = pipe.prepare_file("a.py", src, Tier.T2_ENTERPRISE)
        assert isinstance(res_t2, DeniedFile)
        assert res_t2.reason == "presidio_unavailable"

        res_t0 = pipe.prepare_file("a.py", src, Tier.T0_LOCAL)
        assert not isinstance(res_t0, DeniedFile)
        assert "Jordan Example" in res_t0.text
