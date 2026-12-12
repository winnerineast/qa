"""Group J: regressions found by code review of 9ab3df1 (see the review findings).

J1 the gold check compares only the field the scorer reads.
J2 an adapter failure is an input error (exit 2), not a traceback.
J3 an unreadable data file is recorded with its reason, not fatal.
J4 a dataset that matches two recipes is confirmed by a qualified name, never silently cut.
"""

from __future__ import annotations

import csv
import sys
from pathlib import Path

from _harness_classification import (
    DEFAULT_CLASSIFICATION_NAMES,
    build_classification_project,
    render_classification_spec,
)
from testagent.bench import discover
from testagent.bench.discover import discover_project
from testagent.bench.plan import plan_benchmarks
from testagent.bench.runner import run_benchmark
from testagent.cli import main

STAMPED_CLASSIFIER = '''import json
import sys
import time

for line in sys.stdin:
    if not line.strip():
        continue
    req = json.loads(line)
    number = int(req["query"].split()[-1])
    label = "even" if number % 2 == 0 else "odd"
    print(json.dumps({"case_id": req["case_id"], "label": label, "stamp": time.perf_counter_ns()}), flush=True)
'''


def _write_spec(root: Path, command: list[str]) -> Path:
    spec_path = root / "bench" / "classification-quality.bench.toml"
    spec_path.parent.mkdir(parents=True, exist_ok=True)
    spec_path.write_text(render_classification_spec(root, DEFAULT_CLASSIFICATION_NAMES, command), encoding="utf-8")
    return spec_path


def test_j1_gold_check_ignores_fields_the_scorer_does_not_read(tmp_path):
    root = tmp_path / "t"
    build_classification_project(root)
    (root / "scripts").mkdir(parents=True)
    (root / "scripts" / "stamped.py").write_text(STAMPED_CLASSIFIER, encoding="utf-8")
    spec_path = _write_spec(root, [sys.executable, "scripts/stamped.py"])

    result = run_benchmark(spec_path, root)
    assert "gold_sensitivity" not in result.report["findings"], "an unscored field must not count as reading gold"


def test_j2_adapter_failure_is_an_input_error_not_a_traceback(tmp_path, capsys):
    root = tmp_path / "t"
    build_classification_project(root)
    spec_path = _write_spec(root, [sys.executable, "-c", "import sys; sys.exit(3)"])

    code = main(["bench", "run", "--repo", str(root), "--spec", str(spec_path)])
    assert code == 2
    assert "adapter" in capsys.readouterr().err


def test_j3_unreadable_data_file_is_recorded_not_fatal(tmp_path, monkeypatch):
    root = tmp_path / "t"
    build_classification_project(root)
    real_scan = discover._scan_file

    def refuse_held_out(path, rel, fmt):
        if path.name == "heldout.csv":
            raise PermissionError(13, "Permission denied", str(path))
        return real_scan(path, rel, fmt)

    monkeypatch.setattr(discover, "_scan_file", refuse_held_out)
    profile = discover_project(root)
    assert any(entry.startswith("data/heldout.csv:") for entry in profile.skipped)
    assert "data/dev.csv" in [d.path for d in profile.datasets], "other datasets must still be discovered"


def _single_dataset_two_recipes(root: Path) -> None:
    """One query file that matches both retrieval (id, text, reference) and classification (id, text, label)."""
    root.mkdir(parents=True, exist_ok=True)
    corpus = [{"doc_id": f"d{i:02d}", "body": f"document body number {i % 24} about topic {i % 24}"} for i in range(48)]
    queries = [
        {
            "qid": f"q{i:02d}",
            "query": f"question number {i % 24} about topic {i % 24}",
            "doc_id": f"d{i % 10:02d}",
            "label": "yes" if i % 2 == 0 else "no",
        }
        for i in range(48)
    ]
    for name, rows in (("corpus.csv", corpus), ("queries.csv", queries)):
        with (root / name).open("w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)


def test_j4_ambiguous_dataset_path_is_refused_and_qualified_name_selects_one(tmp_path, monkeypatch, capsys):
    repo = tmp_path / "repo"
    _single_dataset_two_recipes(repo)
    recipes = {c.recipe.partition("@")[0] for c in plan_benchmarks(discover_project(repo)).candidates
               if c.dataset == "queries.csv"}
    assert recipes == {"retrieval.recall_at_k", "classification.accuracy"}

    monkeypatch.setattr("sys.stdin.isatty", lambda: False, raising=False)
    code = main(["bench", "init", "--repo", str(repo), "--confirm", "queries.csv"])
    err = capsys.readouterr().err
    assert code == 2
    assert "several recipes" in err and "queries.csv@classification.accuracy" in err
    assert not list((tmp_path / "testagent_home").rglob("*.toml"))

    code = main(["bench", "init", "--repo", str(repo), "--confirm", "queries.csv@classification.accuracy"])
    assert code == 0
    drafts = list((tmp_path / "testagent_home").rglob("bench-draft.bench.toml"))
    text = drafts[0].read_text(encoding="utf-8")
    assert 'recipe = "classification.accuracy@1"' in text
    assert "retrieval" not in text
