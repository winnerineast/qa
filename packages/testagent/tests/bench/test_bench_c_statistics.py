"""Group C: execution and statistics with known answers (DESIGN.md section 50)."""

from __future__ import annotations

import pytest

from _harness import prepare_retrieval_bench, write_spec
from testagent.bench.runner import run_benchmark
from testagent.bench.stats import mcnemar_exact_two_sided, paired_bootstrap_ci


def test_c1_planted_counts_are_recovered(tmp_path):
    truth, spec_path, _ = prepare_retrieval_bench(tmp_path / "t", kind="honest")
    result = run_benchmark(spec_path, tmp_path / "t")

    dev = result.metric("dev", "under_test")
    held = result.metric("heldout", "under_test")
    assert (dev["correct"], dev["total"]) == (truth.dev_honest_correct, truth.dev_total)
    assert (held["correct"], held["total"]) == (truth.heldout_honest_correct, truth.heldout_total)


def test_c2_mcnemar_matches_hand_computed_value():
    # 5 discordant pairs all in one direction: two-sided exact p = 2 * (1/2)^5 = 0.0625.
    assert mcnemar_exact_two_sided(5, 0) == pytest.approx(0.0625)
    assert mcnemar_exact_two_sided(0, 5) == pytest.approx(0.0625)
    # No discordant pairs carry no evidence of a difference.
    assert mcnemar_exact_two_sided(0, 0) == pytest.approx(1.0)


def test_c3_bootstrap_on_constant_difference_collapses_to_point(tmp_path):
    low, high = paired_bootstrap_ci([1] * 10, [1] * 10, seed=1, resamples=2000)
    assert (low, high) == (0.0, 0.0)


def test_c4_same_seed_gives_byte_identical_output(tmp_path):
    _, spec_path, _ = prepare_retrieval_bench(tmp_path / "t", kind="honest")
    first = run_benchmark(spec_path, tmp_path / "t")
    second = run_benchmark(spec_path, tmp_path / "t")
    assert first.body_json == second.body_json
    assert first.body_json.strip(), "the deterministic body must not be empty"


def test_c5_seed_drives_resampling_not_the_point_estimate(tmp_path):
    """The seed controls every bootstrap draw. The point estimate never depends on it.

    On small binary samples the percentile bounds can coincide for different seeds, so the
    oracle checks the resampling itself rather than the interval endpoints.
    """
    from testagent.bench.stats import bootstrap_means

    truth, _, names = prepare_retrieval_bench(tmp_path / "t", kind="honest")
    command = ["python", names["script"], "--corpus", f"{names['data_dir']}/{names['corpus']}"]
    spec_a = write_spec(tmp_path / "t", names, command, seed=1)
    spec_b = write_spec(tmp_path / "t", names, command, seed=2)

    result_a = run_benchmark(spec_a, tmp_path / "t")
    result_b = run_benchmark(spec_b, tmp_path / "t")
    a = result_a.metric("dev", "under_test")
    b = result_b.metric("dev", "under_test")
    assert a["score"] == b["score"]
    assert a["correct"] == b["correct"] == truth.dev_honest_correct

    outcomes = [int(r["correct"]) for r in result_a.case_rows if r["dataset"] == "dev"]
    zeros = [0] * len(outcomes)
    draws_a = bootstrap_means(zeros, outcomes, seed=1, resamples=2000)
    draws_b = bootstrap_means(zeros, outcomes, seed=2, resamples=2000)
    assert draws_a != draws_b, "different seeds must produce different resamples"
    assert draws_a == bootstrap_means(zeros, outcomes, seed=1, resamples=2000), "the same seed must reproduce"


def test_c6_small_n_is_flagged_and_makes_no_confident_claim(tmp_path):
    _, spec_path, _ = prepare_retrieval_bench(tmp_path / "t", kind="honest", n_dev=3, n_heldout=3)
    result = run_benchmark(spec_path, tmp_path / "t")
    dev = result.metric("dev", "under_test")
    assert dev["low_n"] is True
    assert dev.get("significant") in (False, None)
