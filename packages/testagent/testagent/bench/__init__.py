"""Data-driven benchmark factory facade (DESIGN.md sections 49-52)."""

from testagent.bench.adapters import AdapterError
from testagent.bench.compare import (
    CompareError,
    CompareGateConfig,
    compare_gate_config_from_spec,
    compare_result_documents,
    compare_result_files,
    record_bench_compare_to_target,
    render_compare_markdown,
    resolve_compare_gate_config,
)
from testagent.bench.gates import run_preflight
from testagent.bench.recipes.registry import RecipeVersionError
from testagent.bench.report import render_json, render_markdown, result_document
from testagent.bench.runner import STATUS_FLAGGED, STATUS_GATE_FAILED, run_benchmark
from testagent.bench.spec import SpecError, load_spec, resolve_spec_path

__all__ = [
    "STATUS_FLAGGED",
    "STATUS_GATE_FAILED",
    "AdapterError",
    "CompareError",
    "CompareGateConfig",
    "RecipeVersionError",
    "SpecError",
    "compare_gate_config_from_spec",
    "compare_result_documents",
    "compare_result_files",
    "load_spec",
    "record_bench_compare_to_target",
    "render_compare_markdown",
    "render_json",
    "render_markdown",
    "resolve_compare_gate_config",
    "resolve_spec_path",
    "result_document",
    "run_benchmark",
    "run_preflight",
]
