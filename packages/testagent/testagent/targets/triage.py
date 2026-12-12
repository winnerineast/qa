"""Unified deterministic Step-1 project intake profiler and 2-axis triage classifier (FR2/infra)."""

from __future__ import annotations

import hashlib
import json
import re
import tomllib
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from testagent.config import (
    derive_target_name,
    detect_repo_profile,
    has_python_ui_dependency,
    is_requirements_manifest,
)
from testagent.contracts import TargetProfile
from testagent.paths import get_target_dir
from testagent.repo_reader import BatchGitReader, ls_files

RigorLevel = Literal["prototype", "production", "high_risk"]
ProjectTrait = Literal["code", "ui", "rbac", "arch_fr", "bench"]
TriageStatus = Literal["confirmed", "unconfirmed_default"]

VALID_RIGORS: tuple[RigorLevel, ...] = ("prototype", "production", "high_risk")
VALID_TRAITS: tuple[ProjectTrait, ...] = ("code", "ui", "rbac", "arch_fr", "bench")

_CODE_EXTS = frozenset({".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java"})
_UI_MARKERS = frozenset(
    {
        "vite.config.ts",
        "vite.config.js",
        "vite.config.mjs",
        "next.config.js",
        "next.config.mjs",
        "next.config.ts",
        "nuxt.config.ts",
        "svelte.config.js",
        "angular.json",
    }
)
_CI_PREFIXES = (".github/workflows/", ".circleci/")
_CI_FILES = frozenset({".gitlab-ci.yml", "Jenkinsfile", "azure-pipelines.yml"})
_AUTH_HINT_RE = re.compile(r"(?:^|/)(?:auth|login|rbac|permissions?|session|acl)(?:[/_.]|$)", re.IGNORECASE)
_BENCH_SPEC_RE = re.compile(r"^bench/[^/]+\.bench\.toml$", re.IGNORECASE)
_BENCH_DATA_RE = re.compile(r"^(?:bench|eval|evals|datasets)/.+\.(?:jsonl|csv)$", re.IGNORECASE)


class ProjectFingerprint(BaseModel):
    """Read-only structural fingerprint produced from git tree metadata (0 LLM tokens)."""

    model_config = ConfigDict(extra="forbid")

    target: str
    repo: str
    rev: str
    stack: str
    tracked_file_count: int
    source_file_count: int
    top_source_dirs: list[str] = Field(default_factory=list)
    has_tests: bool = False
    has_ci: bool = False
    has_arch_toml: bool = False
    has_bench_spec: bool = False
    has_bench_dataset: bool = False
    has_ui_surface: bool = False
    has_rbac_surface: bool = False
    trait_evidence: dict[str, list[str]] = Field(default_factory=dict)


class TriageProfile(BaseModel):
    """Persisted orthogonal 2-axis Step-1 triage decision (stored under TESTAGENT_HOME)."""

    model_config = ConfigDict(extra="forbid")

    schema_version: int = 1
    target: str
    repo: str
    rev: str
    stack: str
    rigor: RigorLevel
    traits: list[ProjectTrait]
    confirmed: bool = False
    triage_status: TriageStatus = "unconfirmed_default"
    policy_hash: str
    disabled_components: dict[str, str] = Field(default_factory=dict)
    trait_evidence: dict[str, list[str]] = Field(default_factory=dict)
    updated_at: str


def get_triage_profile_path(target: str) -> Path:
    """Return TESTAGENT_HOME/<target>/triage.toml path (never inside target repo)."""
    return get_target_dir(target) / "triage.toml"


def parse_trait_overrides(raw: str | Sequence[str] | None) -> tuple[list[ProjectTrait], list[ProjectTrait]]:
    """Parse `+trait,-trait` override tokens fail-closed; unknown traits or missing signs raise ValueError."""
    if raw is None:
        return [], []
    if isinstance(raw, str):
        tokens = [tok.strip() for tok in raw.split(",") if tok.strip()]
    else:
        tokens = [str(tok).strip() for tok in raw if str(tok).strip()]

    add_traits: list[ProjectTrait] = []
    remove_traits: list[ProjectTrait] = []
    for tok in tokens:
        if tok[0] not in ("+", "-"):
            raise ValueError(
                f"Invalid trait override '{tok}': must start with '+' or '-' (valid: {', '.join(VALID_TRAITS)})."
            )
        name = tok[1:].strip().lower()
        if name not in VALID_TRAITS:
            raise ValueError(
                f"Unknown project trait '{name}' in '{tok}'. Valid traits: {', '.join(VALID_TRAITS)}."
            )
        typed_name: ProjectTrait = name  # type: ignore[assignment]
        if tok[0] == "+":
            if typed_name in remove_traits:
                remove_traits.remove(typed_name)
            if typed_name not in add_traits:
                add_traits.append(typed_name)
        else:
            if typed_name in add_traits:
                add_traits.remove(typed_name)
            if typed_name not in remove_traits:
                remove_traits.append(typed_name)
    return add_traits, remove_traits


def compute_policy_hash(rigor: RigorLevel, traits: Sequence[ProjectTrait]) -> str:
    """Compute a deterministic 16-hex SHA-256 hash of the active `(rigor, traits)` policy."""
    payload = json.dumps({"rigor": rigor, "traits": sorted(set(traits))}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def _find_python_ui_manifest_hit(repo_res: Path, rev: str, tracked: Sequence[str]) -> str | None:
    manifest_hits = [p for p in tracked if is_requirements_manifest(p)][:12]
    if not manifest_hits:
        return None
    with BatchGitReader(repo_res, rev=rev) as reader:
        for mp in manifest_hits:
            txt = reader.read_text(mp) or ""
            if has_python_ui_dependency(mp, txt):
                return f"python_ui_dep:{mp}"
    return None


def profile_repository(
    repo_path: Path,
    *,
    rev: str = "HEAD",
    target_name: str | None = None,
) -> tuple[TargetProfile, ProjectFingerprint]:
    """Scan a git repository strictly read-only to build both TargetProfile and ProjectFingerprint."""
    repo_res = repo_path.resolve()
    derived = target_name or derive_target_name(repo_res)
    prof, stack = detect_repo_profile(repo_res, name=derived, ref=rev)
    tracked = sorted(p.replace("\\", "/") for p in ls_files(repo_res, rev=rev))

    source_files = [p for p in tracked if Path(p).suffix.lower() in _CODE_EXTS]
    top_dirs = sorted({p.split("/", 1)[0] for p in source_files if "/" in p})

    test_hits = [
        p
        for p in tracked
        if p.startswith(("tests/", "test/"))
        or "/__tests__/" in p
        or Path(p).name.startswith("test_")
        or Path(p).name.endswith("_test.go")
        or ".test." in Path(p).name
        or ".spec." in Path(p).name
    ]
    ci_hits = [p for p in tracked if p in _CI_FILES or p.startswith(_CI_PREFIXES)]
    arch_toml_hits = [p for p in tracked if p == "testagent.arch.toml"]
    bench_spec_hits = [p for p in tracked if _BENCH_SPEC_RE.match(p)]
    bench_data_hits = [p for p in tracked if _BENCH_DATA_RE.match(p)]

    ui_hits: list[str] = []
    if prof.ui.start_cmd or prof.ui.base_url:
        ui_hits.append(f"profile.ui(routes={len(prof.ui.routes)})")
    ui_hits.extend(
        p
        for p in tracked
        if Path(p).name in _UI_MARKERS or Path(p).suffix.lower() in {".html", ".vue", ".svelte", ".tsx", ".jsx"}
    )
    if not ui_hits:
        manifest_hit = _find_python_ui_manifest_hit(repo_res, rev, tracked)
        if manifest_hit:
            ui_hits.append(manifest_hit)

    rbac_hits: list[str] = []
    if prof.ui.auth_roles:
        rbac_hits.append(f"ui.auth_roles({len(prof.ui.auth_roles)})")
    if any(r == "/login" or r.startswith("/auth") for r in prof.ui.routes):
        rbac_hits.append("route:/login")
    rbac_hits.extend(p for p in tracked if _AUTH_HINT_RE.search(p))

    trait_evidence: dict[str, list[str]] = {}
    if source_files:
        trait_evidence["code"] = [f"stack={stack}", f"source_files={len(source_files)}"]
    if ui_hits:
        trait_evidence["ui"] = ui_hits[:5]
    if rbac_hits:
        trait_evidence["rbac"] = rbac_hits[:5]
    if arch_toml_hits or len(source_files) >= 12 or len(top_dirs) >= 3:
        ev = list(arch_toml_hits)
        if len(source_files) >= 12 or len(top_dirs) >= 3:
            ev.append(f"source_files={len(source_files)},top_dirs={len(top_dirs)}")
        trait_evidence["arch_fr"] = ev[:5]
    if bench_spec_hits or bench_data_hits:
        trait_evidence["bench"] = (bench_spec_hits + bench_data_hits)[:5]

    fp = ProjectFingerprint(
        target=prof.name,
        repo=repo_res.as_posix(),
        rev=rev,
        stack=stack,
        tracked_file_count=len(tracked),
        source_file_count=len(source_files),
        top_source_dirs=top_dirs,
        has_tests=bool(test_hits) or bool(prof.commands.full_suite),
        has_ci=bool(ci_hits),
        has_arch_toml=bool(arch_toml_hits),
        has_bench_spec=bool(bench_spec_hits),
        has_bench_dataset=bool(bench_data_hits),
        has_ui_surface=bool(ui_hits),
        has_rbac_surface=bool(rbac_hits),
        trait_evidence=trait_evidence,
    )
    return prof, fp


def classify_project(
    fingerprint: ProjectFingerprint,
    *,
    rigor_override: RigorLevel | None = None,
    add_traits: Sequence[ProjectTrait] = (),
    remove_traits: Sequence[ProjectTrait] = (),
    confirmed: bool = False,
) -> TriageProfile:
    """Map structural fingerprint + explicit overrides to an orthogonal `TriageProfile`."""
    detected_traits: list[ProjectTrait] = []
    if fingerprint.source_file_count > 0 or fingerprint.stack != "generic":
        detected_traits.append("code")
    if fingerprint.has_ui_surface:
        detected_traits.append("ui")
    if fingerprint.has_rbac_surface:
        detected_traits.append("rbac")
    if fingerprint.has_arch_toml or fingerprint.source_file_count >= 12 or len(fingerprint.top_source_dirs) >= 3:
        detected_traits.append("arch_fr")
    if fingerprint.has_bench_spec or fingerprint.has_bench_dataset:
        detected_traits.append("bench")
    if not detected_traits:
        detected_traits.append("code")

    trait_set = set(detected_traits)
    trait_set.update(add_traits)
    trait_set.difference_update(remove_traits)
    ordered_traits: list[ProjectTrait] = [t for t in VALID_TRAITS if t in trait_set]

    if rigor_override is not None:
        if rigor_override not in VALID_RIGORS:
            raise ValueError(f"Invalid rigor level '{rigor_override}'. Must be one of {VALID_RIGORS}.")
        rigor: RigorLevel = rigor_override
    elif (
        fingerprint.has_ci
        or fingerprint.has_arch_toml
        or "rbac" in trait_set
        or fingerprint.source_file_count >= 15
    ):
        rigor = "production"
    else:
        rigor = "prototype"

    disabled: dict[str, str] = {}
    for t in VALID_TRAITS:
        if t not in trait_set:
            if t in remove_traits:
                disabled[f"trait:{t}"] = "disabled_by_user_override"
            else:
                disabled[f"trait:{t}"] = "no_structural_signal_detected"

    if rigor == "prototype":
        disabled["arch_audit_fast_lane"] = (
            "skipped_by_policy (default off for rigor=prototype unless +arch_fr or --focus arch)"
            if "arch_fr" not in trait_set
            else "advisory_only (rigor=prototype)"
        )
        disabled["invariants_ledger"] = "disabled_by_policy (enabled for production and high_risk rigor)"
        disabled["comprehension_brief"] = "disabled_by_policy (enabled for production and high_risk rigor)"
        disabled["side_by_side_verifier"] = "disabled_by_policy (requires rigor=production or high_risk)"
    elif rigor == "production":
        disabled["side_by_side_verifier"] = (
            "escalation_only (wakes on FixLoop >= 2 failures, bench regression, or multi-patch conflict)"
        )
    else:
        disabled["side_by_side_verifier"] = "escalation_ready (active on candidate comparison or regression)"
    disabled["process_advisor"] = "insufficient_history (read-only cross-run advisor requires >= 5 completed runs)"

    return TriageProfile(
        target=fingerprint.target,
        repo=fingerprint.repo,
        rev=fingerprint.rev,
        stack=fingerprint.stack,
        rigor=rigor,
        traits=ordered_traits,
        confirmed=confirmed,
        triage_status="confirmed" if confirmed else "unconfirmed_default",
        policy_hash=compute_policy_hash(rigor, ordered_traits),
        disabled_components=disabled,
        trait_evidence=fingerprint.trait_evidence,
        updated_at=datetime.now(UTC).isoformat(),
    )


def save_triage_profile(profile: TriageProfile) -> Path:
    """Persist `TriageProfile` strictly under `TESTAGENT_HOME/<target>/triage.toml` (UTF-8 without BOM)."""
    path = get_triage_profile_path(profile.target)
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        f"# TestAgent Step-1 Project Triage Profile ({profile.target})",
        f"schema_version = {profile.schema_version}",
        f"target = {json.dumps(profile.target)}",
        f"repo = {json.dumps(profile.repo)}",
        f"rev = {json.dumps(profile.rev)}",
        f"stack = {json.dumps(profile.stack)}",
        f"rigor = {json.dumps(profile.rigor)}",
        f"traits = {json.dumps(list(profile.traits))}",
        f"confirmed = {'true' if profile.confirmed else 'false'}",
        f"triage_status = {json.dumps(profile.triage_status)}",
        f"policy_hash = {json.dumps(profile.policy_hash)}",
        f"updated_at = {json.dumps(profile.updated_at)}",
        "",
        "[disabled_components]",
    ]
    for k, v in sorted(profile.disabled_components.items()):
        lines.append(f"{json.dumps(k)} = {json.dumps(v)}")
    lines.extend(["", "[trait_evidence]"])
    for k, vals in sorted(profile.trait_evidence.items()):
        lines.append(f"{json.dumps(k)} = {json.dumps(list(vals))}")
    lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def escalation_triggers_for_rigor(rigor: RigorLevel) -> list[str]:
    """Return Stage-2 PolicyRouter escalation triggers enabled for a rigor level."""
    if rigor == "prototype":
        return []
    if rigor == "production":
        return [
            "fix_loop_repeat >= 2 -> dead_end_ledger + side_by_side_verifier",
            "cross_layer_or_deleted_module -> verify_refactor + comprehension_brief",
            "bench_regression -> needs_human_decision + side_by_side_verifier",
        ]
    return [
        "mandatory: comprehension_brief + verify_refactor",
        "fix_loop_repeat >= 1 -> dead_end_ledger + side_by_side_verifier (expanded budget)",
        "bench_regression -> mandatory_human_decision + side_by_side_verifier",
    ]


def resolve_or_update_triage_profile(
    repo_res: Path,
    prof: TargetProfile,
    *,
    rigor: RigorLevel | None = None,
    traits: str | Sequence[str] | None = None,
    confirm: bool = False,
    persist: bool = False,
    fingerprint: ProjectFingerprint | None = None,
) -> tuple[TriageProfile, Path]:
    """Resolve persisted triage profile or compute/update one from repo structure and overrides."""
    add_t, rem_t = parse_trait_overrides(traits)
    saved = load_triage_profile(prof.name)
    triage_path = get_triage_profile_path(prof.name)

    if saved is not None and rigor is None and not add_t and not rem_t and not confirm:
        return saved, triage_path

    if fingerprint is None:
        _, fingerprint = profile_repository(repo_res, rev=prof.default_ref or "HEAD", target_name=prof.name)

    if saved is not None:
        eff_rigor: RigorLevel = rigor if rigor is not None else saved.rigor
        trait_set = set(saved.traits)
        trait_set.update(add_t)
        trait_set.difference_update(rem_t)
        base_add = [t for t in trait_set if t not in fingerprint.trait_evidence]
        base_rem = [t for t in VALID_TRAITS if t not in trait_set]
        triage_prof = classify_project(
            fingerprint,
            rigor_override=eff_rigor,
            add_traits=base_add,  # type: ignore[arg-type]
            remove_traits=base_rem,  # type: ignore[arg-type]
            confirmed=confirm or saved.confirmed,
        )
    else:
        triage_prof = classify_project(
            fingerprint,
            rigor_override=rigor,
            add_traits=add_t,
            remove_traits=rem_t,
            confirmed=confirm,
        )

    if persist:
        triage_path = save_triage_profile(triage_prof)
    return triage_prof, triage_path


def load_triage_profile(target: str) -> TriageProfile | None:
    """Load persisted `TESTAGENT_HOME/<target>/triage.toml` fail-closed via `extra='forbid'`."""
    path = get_triage_profile_path(target)
    if not path.is_file():
        return None
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    return TriageProfile.model_validate(data)


def render_triage_card(
    profile: TriageProfile,
    *,
    triage_path: Path,
    planned_probes: Sequence[str],
    mode: str,
    focus: str,
    max_tier: str,
    escalation_triggers: Sequence[str],
) -> str:
    """Format a scannable Step-1 Triage Card summarizing Rigor x Traits and next confirmation steps."""
    traits_str = ", ".join(f"+{t}" for t in profile.traits)
    lines = [
        f"=== TestAgent Step-1 Triage Card : {profile.target} ===",
        f"Repo:          {profile.repo} (stack={profile.stack})",
        f"Triage:        rigor={profile.rigor} | traits=[{traits_str}]",
        f"Status:        {profile.triage_status} (policy_hash={profile.policy_hash})",
        f"State Path:    {triage_path}",
        "",
        f"Enabled Fast Lane (mode={mode}, focus={focus}, max_tier={max_tier}):",
        f"  Probes:      {', '.join(planned_probes) if planned_probes else '(none)'}",
    ]
    if profile.trait_evidence:
        lines.append("  Evidence:")
        for trait_name, ev in sorted(profile.trait_evidence.items()):
            lines.append(f"    - +{trait_name}: {', '.join(ev)}")

    lines.extend(["", "Stage-2 Escalation Triggers:"])
    if escalation_triggers:
        for trig in escalation_triggers:
            lines.append(f"  - {trig}")
    else:
        lines.append("  - none (prototype rigor uses deterministic fast lane only)")

    if profile.disabled_components:
        lines.extend(["", "Disabled / Deferred Components:"])
        for comp, reason in sorted(profile.disabled_components.items()):
            lines.append(f"  - {comp}: {reason}")

    lines.extend(
        [
            "",
            "Next Actions:",
            f'  - Confirm triage:   testagent plan "{profile.repo}" --confirm',
            f'  - Override profile: testagent plan "{profile.repo}" --rigor high_risk --traits +bench,-ui --confirm',
            f'  - Execute check:    testagent check "{profile.repo}" --mode {mode}',
        ]
    )
    return "\n".join(lines)
