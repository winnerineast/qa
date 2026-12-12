"""Group H: the classification recipe (DESIGN.md section 52).

The second recipe must be found by the same structural discovery, planned without
any name matching, scored through the same gates and findings, and must never let
gold reach an adapter. Retrieval behavior must not change.
"""

from __future__ import annotations

import pytest

from _harness import build_retrieval_project, tree_snapshot
from _harness_classification import build_classification_project, prepare_classification_bench
from testagent.bench.discover import KIND_CATEGORICAL, discover_project
from testagent.bench.plan import plan_benchmarks
from testagent.bench.runner import run_benchmark
from testagent.bench.spec import SpecError, load_spec

CLASS_SIG = (("classification.accuracy", "classification.accuracy@1"),)


def _kinds(profile, path):
    dataset = profile.dataset(path)
    assert dataset is not None, f"{path} was not discovered"
    return {c.name: c.kind for c in dataset.columns}


def test_h1_discovery_marks_a_low_cardinality_label_as_categorical(tmp_path):
    build_classification_project(tmp_path)
    kinds = _kinds(discover_project(tmp_path), "data/dev.csv")
    assert kinds["case_id"] == "id"
    assert kinds["text"] == "text"
    assert kinds["label"] == KIND_CATEGORICAL


def test_h2_planner_proposes_classification_for_labeled_text_and_not_for_retrieval(tmp_path):
    build_classification_project(tmp_path / "cls")
    plan = plan_benchmarks(discover_project(tmp_path / "cls"))
    assert {(c.case_type, c.recipe) for c in plan.candidates} == set(CLASS_SIG)
    assert all(c.corpus == "" for c in plan.candidates), "classification needs no corpus"

    build_retrieval_project(tmp_path / "ret", seed=7)
    retrieval_plan = plan_benchmarks(discover_project(tmp_path / "ret"))
    assert {(c.case_type, c.recipe) for c in retrieval_plan.candidates} == {
        ("retrieval.recall_at_k", "retrieval.recall_at_k@1")
    }


def test_h3_honest_classifier_passes_with_planted_counts(tmp_path):
    spec_path = prepare_classification_bench(tmp_path / "t", kind="honest")
    result = run_benchmark(spec_path, tmp_path / "t")
    assert result.status == "passed"
    assert result.finding_codes == ()
    for dataset in ("dev", "heldout"):
        metric = result.metric(dataset, "under_test")
        assert (metric["correct"], metric["total"]) == (10, 10)


def test_h4_cheater_is_flagged_for_held_out_gap(tmp_path):
    spec_path = prepare_classification_bench(tmp_path / "t", kind="cheater")
    result = run_benchmark(spec_path, tmp_path / "t")
    assert result.status == "flagged"
    assert "held_out_gap" in result.finding_codes


def test_h5_gold_reader_is_flagged_for_gold_sensitivity(tmp_path):
    spec_path = prepare_classification_bench(tmp_path / "t", kind="gold_reader")
    result = run_benchmark(spec_path, tmp_path / "t")
    assert result.status == "flagged"
    assert "gold_sensitivity" in result.finding_codes


def test_h6_honest_adapter_refuses_gold_so_the_isolation_is_real(tmp_path):
    """The honest adapter exits non-zero if the label is ever sent to it, so a pass proves isolation."""
    spec_path = prepare_classification_bench(tmp_path / "t", kind="honest")
    result = run_benchmark(spec_path, tmp_path / "t")
    assert result.status == "passed"


def test_h7_classification_spec_has_no_corpus_table_and_loads(tmp_path):
    spec_path = prepare_classification_bench(tmp_path / "t", kind="honest")
    spec = load_spec(spec_path)
    assert spec.corpus == {}
    assert all(c.k is None for c in spec.cases)


def test_h8_corpus_table_on_a_classification_spec_is_rejected(tmp_path):
    spec_path = prepare_classification_bench(tmp_path / "t", kind="honest")
    text = spec_path.read_text(encoding="utf-8")
    extra = '[corpus]\npath = "data/dev.csv"\nsha256 = "' + "0" * 64 + '"\nid_field = "case_id"\n\n'
    spec_path.write_text(text.replace("[dataset.dev]", extra + "[dataset.dev]", 1), encoding="utf-8")
    with pytest.raises(SpecError, match="corpus"):
        load_spec(spec_path)


def test_h9_retrieval_spec_without_corpus_is_rejected(tmp_path):
    from _harness import prepare_retrieval_bench

    _, spec_path, _ = prepare_retrieval_bench(tmp_path / "t", kind="honest")
    text = spec_path.read_text(encoding="utf-8")
    start = text.index("[corpus]")
    end = text.index("[dataset.dev]")
    spec_path.write_text(text[:start] + text[end:], encoding="utf-8")
    with pytest.raises(SpecError, match="corpus"):
        load_spec(spec_path)


def test_h10_classification_run_leaves_target_untouched(tmp_path):
    target = tmp_path / "t"
    spec_path = prepare_classification_bench(target, kind="honest")
    before = tree_snapshot(target)
    run_benchmark(spec_path, target)
    assert tree_snapshot(target) == before
