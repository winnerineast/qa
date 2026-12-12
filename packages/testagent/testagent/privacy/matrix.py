"""Permission matrix loader, override validator, and monotonicity checker."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
from typing import Any

from testagent.config import load_matrix_toml
from testagent.contracts import Tier

TIER_NAMES: tuple[str, ...] = ("T0_LOCAL", "T1_TRUSTED_HOST", "T2_ENTERPRISE", "T3_PUBLIC")

REVEAL_RANK: dict[str, int] = {
    "deny": 0,
    "metadata_only": 1,
    "abstracted": 2,
    "masked": 3,
    "pseudonymized": 4,
    "raw": 5,
    "full": 5,
}

STANDARD_LEVELS: frozenset[str] = frozenset({"raw", "pseudonymized", "masked", "abstracted", "metadata_only", "deny"})
CODE_LOGIC_LEVELS: frozenset[str] = frozenset({"full", "abstracted", "metadata_only", "deny"})

REQUIRED_CATEGORIES: tuple[str, ...] = (
    "secret_file",
    "client_data",
    "public_oss",
    "code_logic",
    "test_output",
    "secret",
    "pii",
    "infra_identifier",
    "business_term",
    "comment_doc_literal",
    "code_identifier",
    "file_path",
    "ui_dom_tree",
    "ui_screenshot",
)


class MatrixValidationError(ValueError):
    """Raised when permission_matrix.toml or profile overrides are invalid."""


@dataclass(frozen=True)
class MatrixEntry:
    """Validated category row in the permission matrix."""

    category: str
    scope: str
    levels: dict[Tier, str]


class PermissionMatrix:
    """Governs per-tier disclosure levels with strict monotonicity and override rules."""

    def __init__(
        self,
        *,
        version: str,
        categories: dict[str, MatrixEntry],
        profile_overrides: dict[str, dict[Tier, str]] | None = None,
        endpoint_overrides: dict[str, dict[str, dict[Tier, str]]] | None = None,
        approved_cells: set[tuple[str | None, str, Tier]] | None = None,
    ) -> None:
        self.version = version
        self.categories = dict(categories)
        self.profile_overrides = dict(profile_overrides or {})
        self.endpoint_overrides = dict(endpoint_overrides or {})
        self.approved_cells = set(approved_cells or set())
        self.validate()

    @classmethod
    def load(
        cls,
        matrix_path: Path | None = None,
        *,
        overrides: dict[str, Any] | None = None,
    ) -> "PermissionMatrix":
        raw = load_matrix_toml(matrix_path)
        return cls.from_raw(raw, overrides=overrides)

    @classmethod
    def from_raw(
        cls,
        raw: dict[str, Any],
        *,
        overrides: dict[str, Any] | None = None,
    ) -> "PermissionMatrix":
        unknown_top = set(raw.keys()) - {"matrix_version", "category"}
        if unknown_top:
            raise MatrixValidationError(f"Unknown top-level keys in matrix: {sorted(unknown_top)}")
        version = str(raw.get("matrix_version") or "").strip()
        if not version:
            raise MatrixValidationError("matrix_version is required")
        raw_cats = raw.get("category")
        if not isinstance(raw_cats, dict):
            raise MatrixValidationError("[category] table is required")

        categories: dict[str, MatrixEntry] = {}
        for cat_name, cat_tbl in raw_cats.items():
            if not isinstance(cat_tbl, dict):
                raise MatrixValidationError(f"Category '{cat_name}' must be a table")
            unknown_keys = set(cat_tbl.keys()) - {"scope", *TIER_NAMES}
            if unknown_keys:
                raise MatrixValidationError(f"Unknown keys in category '{cat_name}': {sorted(unknown_keys)}")
            scope = cat_tbl.get("scope")
            if scope not in ("file", "span"):
                raise MatrixValidationError(f"Invalid scope '{scope}' on category '{cat_name}'")
            levels: dict[Tier, str] = {}
            for tname in TIER_NAMES:
                if tname not in cat_tbl:
                    raise MatrixValidationError(f"Category '{cat_name}' missing tier '{tname}'")
                lvl = str(cat_tbl[tname])
                _validate_level_for_category(cat_name, lvl)
                levels[Tier[tname]] = lvl
            categories[cat_name] = MatrixEntry(category=cat_name, scope=scope, levels=levels)

        profile_ov: dict[str, dict[Tier, str]] = {}
        endpoint_ov: dict[str, dict[str, dict[Tier, str]]] = {}
        approved_cells: set[tuple[str | None, str, Tier]] = set()

        if overrides:
            for key, val in overrides.items():
                if key == "endpoint":
                    if not isinstance(val, dict):
                        raise MatrixValidationError("matrix_overrides.endpoint must be a table")
                    for ep_id, ep_cats in val.items():
                        if not isinstance(ep_cats, dict):
                            raise MatrixValidationError(f"endpoint override '{ep_id}' must be a table")
                        ep_map: dict[str, dict[Tier, str]] = {}
                        for cat_name, ov_tbl in ep_cats.items():
                            ov_levels, approved = _parse_override_table(
                                cat_name, ov_tbl, categories, endpoint_id=ep_id
                            )
                            ep_map[cat_name] = ov_levels
                            if approved:
                                for t in ov_levels:
                                    approved_cells.add((ep_id, cat_name, t))
                        endpoint_ov[ep_id] = ep_map
                else:
                    ov_levels, approved = _parse_override_table(key, val, categories, endpoint_id=None)
                    profile_ov[key] = ov_levels
                    if approved:
                        for t in ov_levels:
                            approved_cells.add((None, key, t))

        return cls(
            version=version,
            categories=categories,
            profile_overrides=profile_ov,
            endpoint_overrides=endpoint_ov,
            approved_cells=approved_cells,
        )

    def validate(self) -> None:
        missing_cats = [c for c in REQUIRED_CATEGORIES if c not in self.categories]
        if missing_cats:
            raise MatrixValidationError(f"Missing required matrix categories: {missing_cats}")
        for cat_name, entry in self.categories.items():
            for tname in TIER_NAMES:
                t = Tier[tname]
                if t not in entry.levels:
                    raise MatrixValidationError(f"Category '{cat_name}' missing tier '{tname}'")
                _validate_level_for_category(cat_name, entry.levels[t])
            _check_monotonic(cat_name, entry.levels, approved=set(), endpoint_id=None)

        # Check effective monotonicity for profile-level and each endpoint-level view.
        for cat_name in self.categories:
            eff_profile = {t: self.level(cat_name, t, endpoint_id=None) for t in Tier}
            prof_approved = {t for (ep, c, t) in self.approved_cells if ep is None and c == cat_name}
            _check_monotonic(cat_name, eff_profile, approved=prof_approved, endpoint_id=None)
            for ep_id in self.endpoint_overrides:
                eff_ep = {t: self.level(cat_name, t, endpoint_id=ep_id) for t in Tier}
                ep_approved = {
                    t for (ep, c, t) in self.approved_cells if ep in (None, ep_id) and c == cat_name
                }
                _check_monotonic(cat_name, eff_ep, approved=ep_approved, endpoint_id=ep_id)

    def level(self, category: str, tier: Tier, *, endpoint_id: str | None = None) -> str:
        """Return effective disclosure level for `(category, tier, endpoint_id)`."""
        if category not in self.categories:
            raise KeyError(f"Unknown matrix category: '{category}'")
        if endpoint_id and endpoint_id in self.endpoint_overrides:
            ep_cat = self.endpoint_overrides[endpoint_id].get(category)
            if ep_cat and tier in ep_cat:
                return ep_cat[tier]
        prof_cat = self.profile_overrides.get(category)
        if prof_cat and tier in prof_cat:
            return prof_cat[tier]
        return self.categories[category].levels[tier]

    def is_overridden(self, category: str, tier: Tier, *, endpoint_id: str | None = None) -> bool:
        """Return True if an active profile or endpoint override modifies this cell."""
        if endpoint_id and endpoint_id in self.endpoint_overrides:
            if tier in self.endpoint_overrides[endpoint_id].get(category, {}):
                return True
        return tier in self.profile_overrides.get(category, {})

    def canonical_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "categories": {
                c: {
                    "scope": e.scope,
                    "levels": {t.name: e.levels[t] for t in Tier},
                }
                for c, e in sorted(self.categories.items())
            },
            "profile_overrides": {
                c: {t.name: lvl for t, lvl in sorted(m.items(), key=lambda kv: int(kv[0]))}
                for c, m in sorted(self.profile_overrides.items())
            },
            "endpoint_overrides": {
                ep: {
                    c: {t.name: lvl for t, lvl in sorted(m.items(), key=lambda kv: int(kv[0]))}
                    for c, m in sorted(cats.items())
                }
                for ep, cats in sorted(self.endpoint_overrides.items())
            },
        }

    @property
    def matrix_hash(self) -> str:
        payload = json.dumps(self.canonical_dict(), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def _validate_level_for_category(category: str, level: str) -> None:
    allowed = CODE_LOGIC_LEVELS if category == "code_logic" else STANDARD_LEVELS
    if level not in allowed:
        raise MatrixValidationError(
            f"Invalid level '{level}' for category '{category}' (allowed: {sorted(allowed)})"
        )


def _parse_override_table(
    cat_name: str,
    ov_tbl: Any,
    categories: dict[str, MatrixEntry],
    *,
    endpoint_id: str | None,
) -> tuple[dict[Tier, str], bool]:
    if cat_name not in categories:
        raise MatrixValidationError(f"Override references unknown category '{cat_name}'")
    if not isinstance(ov_tbl, dict):
        raise MatrixValidationError(f"Override for '{cat_name}' must be a table")
    unknown = set(ov_tbl.keys()) - {"owner_approved", *TIER_NAMES}
    if unknown:
        raise MatrixValidationError(f"Unknown keys in override for '{cat_name}': {sorted(unknown)}")
    approved_raw = str(ov_tbl.get("owner_approved") or "").strip()
    approved = bool(approved_raw)
    base_levels = categories[cat_name].levels
    out: dict[Tier, str] = {}
    for tname in TIER_NAMES:
        if tname not in ov_tbl:
            continue
        t = Tier[tname]
        lvl = str(ov_tbl[tname])
        _validate_level_for_category(cat_name, lvl)
        if REVEAL_RANK[lvl] > REVEAL_RANK[base_levels[t]] and not approved:
            scope_lbl = f"endpoint '{endpoint_id}'" if endpoint_id else "profile"
            raise MatrixValidationError(
                f"Loosening {scope_lbl} override for '{cat_name}.{tname}' ('{base_levels[t]}' -> '{lvl}') "
                "requires 'owner_approved = \"<date> <reason>\"'"
            )
        out[t] = lvl
    return out, approved


def _check_monotonic(
    cat_name: str,
    levels: dict[Tier, str],
    *,
    approved: set[Tier],
    endpoint_id: str | None,
) -> None:
    tiers = [Tier.T0_LOCAL, Tier.T1_TRUSTED_HOST, Tier.T2_ENTERPRISE, Tier.T3_PUBLIC]
    for i in range(len(tiers) - 1):
        low_t, high_t = tiers[i], tiers[i + 1]
        if REVEAL_RANK[levels[high_t]] > REVEAL_RANK[levels[low_t]] and high_t not in approved:
            scope_lbl = f"endpoint '{endpoint_id}'" if endpoint_id else "matrix"
            raise MatrixValidationError(
                f"Non-monotonic {scope_lbl} levels on '{cat_name}': "
                f"{high_t.name}='{levels[high_t]}' is more revealing than {low_t.name}='{levels[low_t]}'"
            )
