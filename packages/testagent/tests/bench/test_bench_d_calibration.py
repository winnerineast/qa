"""Group D: benchmark calibration with known adapters (DESIGN.md section 50).

The honest adapter must pass. The cheater and the gold-reading mutant must be
flagged. These three are the self-test that proves the benchmark can tell them apart.
"""

from __future__ import annotations

from _harness import prepare_retrieval_bench
from testagent.bench.runner import run_benchmark


def test_d1_honest_adapter_passes_all_gates_without_findings(tmp_path):
    _, spec_path, _ = prepare_retrieval_bench(tmp_path / "t", kind="honest")
    result = run_benchmark(spec_path, tmp_path / "t")
    assert result.status == "passed"
    assert result.gate_failures == ()
    assert result.finding_codes == ()


def test_d2_cheater_is_flagged_for_held_out_gap(tmp_path):
    _, spec_path, _ = prepare_retrieval_bench(tmp_path / "t", kind="cheater")
    result = run_benchmark(spec_path, tmp_path / "t")
    assert result.status == "flagged"
    assert "held_out_gap" in result.finding_codes
    dev = result.metric("dev", "under_test")
    held = result.metric("heldout", "under_test")
    assert dev["score"] > held["score"], "the cheater must look perfect on dev only"


def test_d3_gold_reader_is_flagged_for_gold_sensitivity(tmp_path):
    _, spec_path, _ = prepare_retrieval_bench(tmp_path / "t", kind="gold_reader")
    result = run_benchmark(spec_path, tmp_path / "t")
    assert result.status == "flagged"
    assert "gold_sensitivity" in result.finding_codes
