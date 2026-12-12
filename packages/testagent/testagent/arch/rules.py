"""Dual-mode architecture rule loading, inference, and fail-closed validation."""

from __future__ import annotations

import tomllib
from pathlib import Path, PurePosixPath
from typing import Any

from testagent.arch.fr_matrix import topological_fr_order
from testagent.contracts import ArchConfig, ArchFrRule, ArchLayerRule, ArchMap, TargetProfile


def _deep_merge_arch(base: dict[str, Any], overlay: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, val in overlay.items():
        merged[key] = val
    return merged


def load_effective_arch_config(profile: TargetProfile, repo_dir: Path) -> tuple[ArchConfig, Path | None]:
    """Load `profile.arch` overlaid read-only with optional `<repo>/testagent.arch.toml`."""
    rules_file = repo_dir / "testagent.arch.toml"
    if not rules_file.is_file():
        return profile.arch, None

    with rules_file.open("rb") as fh:
        raw = tomllib.load(fh)
    if not isinstance(raw, dict):
        raise ValueError(f"Expected TOML table in {rules_file}")

    overlay: dict[str, Any]
    if list(raw.keys()) == ["arch"] and isinstance(raw["arch"], dict):
        overlay = raw["arch"]
    else:
        overlay = raw

    merged = _deep_merge_arch(profile.arch.model_dump(mode="python"), overlay)
    return ArchConfig.model_validate(merged), rules_file


def _humanize_group_name(name: str) -> str:
    return " ".join(part.capitalize() for part in name.replace("-", "_").split("_") if part) or name


def infer_initial_arch_rules(arch_map: ArchMap, *, with_fr: bool = False) -> ArchConfig:
    """Synthesize conservative starter layer boundaries (and optional FR-DP matrix rules) from an observed ArchMap."""
    dir_counts: dict[str, int] = {}
    for mod in arch_map.modules:
        parts = PurePosixPath(mod.id).parts
        if len(parts) >= 2:
            top = f"{parts[0]}/{parts[1]}" if parts[0] in {"src", "pkg", "app", "testagent"} and len(parts) >= 3 else parts[0]
        else:
            top = parts[0]
        dir_counts[top] = dir_counts.get(top, 0) + 1

    layers: list[ArchLayerRule] = []
    # Map layer name -> globs based on observed subtrees with >= 2 modules (or top 8 groups)
    candidates = sorted(dir_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:8]
    assigned_layers: dict[str, str] = {}
    for prefix, _cnt in candidates:
        layer_name = prefix.replace("/", "_").replace(".", "_")
        glob_pat = f"{prefix}/**" if any("/" in m.id and m.id.startswith(prefix + "/") for m in arch_map.modules) else prefix
        layers.append(ArchLayerRule(name=layer_name, globs=[glob_pat]))
        for m in arch_map.modules:
            if m.id == prefix or m.id.startswith(prefix + "/"):
                assigned_layers[m.id] = layer_name

    # Build observed adjacency between layers to freeze current clean separation
    observed_edges: set[tuple[str, str]] = set()
    for edge in arch_map.edges:
        if edge.kind != "import":
            continue
        sl = assigned_layers.get(edge.from_module)
        dl = assigned_layers.get(edge.to_module)
        if sl and dl and sl != dl:
            observed_edges.add((sl, dl))

    layer_names = [layer.name for layer in layers]
    final_layers: list[ArchLayerRule] = []
    for layer in layers:
        allowed = sorted({dl for sl, dl in observed_edges if sl == layer.name})
        # Only freeze allow_imports_from when the layer actually stays decoupled from at least one peer
        if len(layer_names) >= 3 and len(allowed) < len(layer_names) - 1:
            final_layers.append(
                ArchLayerRule(
                    name=layer.name,
                    globs=layer.globs,
                    allow_imports_from=allowed,
                )
            )
        else:
            final_layers.append(layer)

    if with_fr and final_layers:
        dep_adj: dict[str, set[str]] = {layer.name: set() for layer in final_layers}
        for sl, dl in observed_edges:
            if sl in dep_adj and dl in dep_adj and sl != dl:
                dep_adj[sl].add(dl)
        ordered_names, _ = topological_fr_order([layer.name for layer in final_layers], dep_adj)
        layer_by_name = {layer.name: layer for layer in final_layers}
        fr_rules = [
            ArchFrRule(
                id=f"FR{idx}",
                name=_humanize_group_name(lname),
                dp_globs=list(layer_by_name[lname].globs),
                description=f"Starter FR inferred from layer '{lname}' (refine to domain capability).",
            )
            for idx, lname in enumerate(ordered_names, start=1)
        ]
        return ArchConfig(
            enabled=True,
            layers=final_layers,
            functional_requirements=fr_rules,
            fr_transitive=True,
            fr_include_co_change=False,
            fr_enforce_declared_order=True,
            max_cycles=0,
            entropy_budget_delta=0,
        )

    return ArchConfig(
        enabled=True,
        layers=final_layers,
        max_cycles=0,
        entropy_budget_delta=0,
    )


def render_arch_toml(cfg: ArchConfig) -> str:
    """Serialize `ArchConfig` into readable `testagent.arch.toml` text."""
    lines = [
        "# TestAgent enforceable architecture governance rules",
        f"enabled = {'true' if cfg.enabled else 'false'}",
        f"max_cycles = {cfg.max_cycles}",
        f"max_module_loc = {cfg.max_module_loc}",
        f"max_fan_out = {cfg.max_fan_out}",
        f"duplicate_min_lines = {cfg.duplicate_min_lines}",
        f"co_change_commits = {cfg.co_change_commits}",
        f"co_change_min_commits = {cfg.co_change_min_commits}",
        f"co_change_min_ratio = {cfg.co_change_min_ratio}",
        f"shallow_wrapper_max_body_lines = {cfg.shallow_wrapper_max_body_lines}",
        f"allow_barrel_files = {'true' if cfg.allow_barrel_files else 'false'}",
        f"entropy_budget_delta = {cfg.entropy_budget_delta}",
    ]
    if cfg.functional_requirements:
        lines.extend(
            [
                f"fr_transitive = {'true' if cfg.fr_transitive else 'false'}",
                f"fr_include_co_change = {'true' if cfg.fr_include_co_change else 'false'}",
                f"fr_enforce_declared_order = {'true' if cfg.fr_enforce_declared_order else 'false'}",
            ]
        )
    for layer in cfg.layers:
        globs_s = ", ".join(f'"{g}"' for g in layer.globs)
        lines.extend(["", "[[layers]]", f'name = "{layer.name}"', f"globs = [{globs_s}]"])
        if layer.forbid_imports_from:
            forb_s = ", ".join(f'"{x}"' for x in layer.forbid_imports_from)
            lines.append(f"forbid_imports_from = [{forb_s}]")
        if layer.allow_imports_from is not None:
            allow_s = ", ".join(f'"{x}"' for x in layer.allow_imports_from)
            lines.append(f"allow_imports_from = [{allow_s}]")
    for owner in cfg.canonical_owners:
        owners_s = ", ".join(f'"{g}"' for g in owner.owner_globs)
        lines.extend(["", "[[canonical_owners]]", f'concept = "{owner.concept}"', f"owner_globs = [{owners_s}]"])
        if owner.symbol_patterns:
            pats_s = ", ".join(f'"{p}"' for p in owner.symbol_patterns)
            lines.append(f"symbol_patterns = [{pats_s}]")
    for fr in cfg.functional_requirements:
        dps_s = ", ".join(f'"{g}"' for g in fr.dp_globs)
        lines.extend(
            [
                "",
                "[[functional_requirements]]",
                f'id = "{fr.id}"',
                f'name = "{fr.name}"',
                f"dp_globs = [{dps_s}]",
            ]
        )
        if fr.description:
            lines.append(f'description = "{fr.description}"')
    return "\n".join(lines) + "\n"
