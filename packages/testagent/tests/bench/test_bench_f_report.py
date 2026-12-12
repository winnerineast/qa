"""Group F: report fidelity (DESIGN.md section 50).

The report is a view over stored results. Every number must recompute from the
case-level rows, and every case type that ran must have a section.
"""

from __future__ import annotations

from _harness import prepare_retrieval_bench
from testagent.bench.runner import run_benchmark


def test_f1_reported_numbers_recompute_from_case_rows(tmp_path):
    _, spec_path, _ = prepare_retrieval_bench(tmp_path / "t", kind="honest")
    result = run_benchmark(spec_path, tmp_path / "t")

    for dataset in ("dev", "heldout"):
        rows = [r for r in result.case_rows if r["dataset"] == dataset and r["arm"] == "under_test"]
        reported = result.report["metrics"][dataset]["under_test"]
        assert reported["total"] == len(rows)
        assert reported["correct"] == sum(1 for r in rows if r["correct"])


def test_f2_one_section_per_case_type_that_ran(tmp_path):
    _, spec_path, _ = prepare_retrieval_bench(tmp_path / "t", kind="honest")
    result = run_benchmark(spec_path, tmp_path / "t")

    sections = set(result.report["sections"])
    case_sections = {s for s in sections if "." in s}
    assert case_sections == {"retrieval.recall_at_k"}
    assert "gates" in sections


def test_f3_cost_fields_present_per_arm_even_when_zero(tmp_path):
    _, spec_path, _ = prepare_retrieval_bench(tmp_path / "t", kind="honest")
    result = run_benchmark(spec_path, tmp_path / "t")

    for dataset in ("dev", "heldout"):
        metric = result.metric(dataset, "under_test")
        assert "latency_p50_ms" in metric
        assert "prompt_tokens" in metric
