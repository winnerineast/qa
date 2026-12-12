"""Group E: isolation and privacy (DESIGN.md section 50)."""

from __future__ import annotations

import os
from pathlib import Path

from _harness import files_containing, prepare_retrieval_bench, tree_snapshot
from testagent.bench.discover import discover_project
from testagent.bench.draft import write_draft
from testagent.bench.plan import plan_benchmarks
from testagent.bench.runner import run_benchmark


def test_e1_canaries_never_leave_adapter_input(tmp_path):
    """Canaries live only in corpus text and dataset notes. They must not reach
    reports, the store, logs, receipts, or drafts."""
    truth, spec_path, _ = prepare_retrieval_bench(tmp_path / "t", kind="honest")
    result = run_benchmark(spec_path, tmp_path / "t")

    home = Path(os.environ["TESTAGENT_HOME"])
    draft_home = tmp_path / "draft_home"
    draft_home.mkdir()
    write_draft(plan_benchmarks(discover_project(tmp_path / "t")).candidates, "t", draft_home)

    for needle in truth.canaries:
        assert needle not in result.body_json
        assert needle not in repr(result.report)
        assert files_containing(home, (needle,)) == []
        assert files_containing(draft_home, (needle,)) == []


def test_e2_full_run_leaves_target_snapshot_unchanged(tmp_path):
    target = tmp_path / "t"
    _, spec_path, _ = prepare_retrieval_bench(target, kind="honest")
    before = tree_snapshot(target)
    run_benchmark(spec_path, target)
    assert tree_snapshot(target) == before


def test_e3_changed_dataset_hash_fails_gate(tmp_path):
    target = tmp_path / "t"
    _, spec_path, names = prepare_retrieval_bench(target, kind="honest")
    dev = target / names["data_dir"] / names["dev"]
    dev.write_text(dev.read_text(encoding="utf-8") + "dev_99,extra query,doc_00,x\n", encoding="utf-8")

    result = run_benchmark(spec_path, target)
    assert result.status == "gate_failed"
    assert "dataset_hash" in result.gate_failures


def test_e4_gate_failure_suppresses_scores(tmp_path):
    # One dev query points at a gold document missing from the corpus: coverage 0.9 < 0.98.
    _, spec_path, _ = prepare_retrieval_bench(tmp_path / "t", kind="honest", missing_gold=1)
    result = run_benchmark(spec_path, tmp_path / "t")
    assert result.status == "gate_failed"
    assert result.scores_reported is False
    assert not result.report.get("metrics"), "no metrics may be reported when a gate fails"
