"""Tests for PermissionMatrix validation, overrides, monotonicity, and hashing."""

from __future__ import annotations

from pathlib import Path

import pytest

from testagent.contracts import Tier
from testagent.paths import get_default_matrix_path
from testagent.privacy.matrix import MatrixValidationError, PermissionMatrix


def test_default_matrix_validates_and_hash_is_stable() -> None:
    m1 = PermissionMatrix.load()
    m2 = PermissionMatrix.load()
    assert m1.matrix_hash == m2.matrix_hash
    assert len(m1.matrix_hash) == 16
    assert m1.level("secret_file", Tier.T0_LOCAL) == "deny"
    assert m1.level("client_data", Tier.T0_LOCAL) == "raw"
    assert m1.level("client_data", Tier.T2_ENTERPRISE) == "deny"
    assert m1.level("code_identifier", Tier.T2_ENTERPRISE) == "raw"
    assert m1.level("code_identifier", Tier.T3_PUBLIC) == "pseudonymized"


def test_missing_tier_raises(tmp_path: Path) -> None:
    bad = tmp_path / "matrix.toml"
    raw = get_default_matrix_path().read_text(encoding="utf-8")
    bad.write_text(raw.replace('T3_PUBLIC = "pseudonymized"\n', "", 1), encoding="utf-8")
    with pytest.raises(MatrixValidationError, match="missing tier"):
        PermissionMatrix.load(bad)


def test_loosening_override_requires_owner_approved() -> None:
    with pytest.raises(MatrixValidationError, match="owner_approved"):
        PermissionMatrix.load(
            overrides={"client_data": {"T2_ENTERPRISE": "raw"}}
        )

    approved = PermissionMatrix.load(
        overrides={"client_data": {"T2_ENTERPRISE": "raw", "owner_approved": "2026-11-27 pilot test"}}
    )
    assert approved.level("client_data", Tier.T2_ENTERPRISE) == "raw"
    assert approved.is_overridden("client_data", Tier.T2_ENTERPRISE) is True
    assert approved.matrix_hash != PermissionMatrix.load().matrix_hash


def test_non_monotonic_base_matrix_raises(tmp_path: Path) -> None:
    bad = tmp_path / "nonmono.toml"
    raw = get_default_matrix_path().read_text(encoding="utf-8")
    bad.write_text(
        raw.replace(
            '[category.pii]\nscope = "span"\nT0_LOCAL = "raw"\nT1_TRUSTED_HOST = "raw"\nT2_ENTERPRISE = "pseudonymized"',
            '[category.pii]\nscope = "span"\nT0_LOCAL = "raw"\nT1_TRUSTED_HOST = "deny"\nT2_ENTERPRISE = "pseudonymized"',
        ),
        encoding="utf-8",
    )
    with pytest.raises(MatrixValidationError, match="Non-monotonic"):
        PermissionMatrix.load(bad)
