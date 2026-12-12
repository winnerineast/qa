"""Architecture governance, dependency graph analysis, rules, and refactor verification."""

from testagent.arch.analyzer import (
    arch_map_path,
    build_arch_map,
    load_arch_map,
    render_arch_map_mermaid,
    save_arch_map,
)
from testagent.arch.fr_matrix import (
    build_fr_design_matrix,
    render_fr_matrix_ascii,
    render_fr_matrix_html,
    render_fr_matrix_markdown,
)
from testagent.arch.rules import (
    infer_initial_arch_rules,
    load_effective_arch_config,
    render_arch_toml,
)
from testagent.arch.verifier import (
    build_deterministic_refactor_tasks,
    load_latest_refactor_plan,
    save_refactor_plan,
    verify_refactor_in_sandbox,
)

__all__ = [
    "arch_map_path",
    "build_arch_map",
    "build_deterministic_refactor_tasks",
    "build_fr_design_matrix",
    "infer_initial_arch_rules",
    "load_arch_map",
    "load_effective_arch_config",
    "load_latest_refactor_plan",
    "render_arch_map_mermaid",
    "render_arch_toml",
    "render_fr_matrix_ascii",
    "render_fr_matrix_html",
    "render_fr_matrix_markdown",
    "save_arch_map",
    "save_refactor_plan",
    "verify_refactor_in_sandbox",
]
