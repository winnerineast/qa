"""Group I: human confirmation before a draft is written (DESIGN.md section 52).

Discovery proposes candidates; only a person can accept one. A draft contains exactly the
confirmed candidates, and a non-interactive run with no confirmation writes nothing.
"""

from __future__ import annotations

import builtins

import pytest

from _harness import build_retrieval_project
from _harness_classification import build_classification_project
from testagent.bench.discover import discover_project
from testagent.bench.draft import write_draft
from testagent.bench.plan import plan_benchmarks
from testagent.cli import main


def _plan(root):
    return plan_benchmarks(discover_project(root))


def _mixed_project(root):
    """A classification dataset and a retrieval dataset in one repo: two recipes, two candidates."""
    build_classification_project(root)
    build_retrieval_project(root, seed=7, names={"data_dir": "data", "corpus": "corpus.jsonl", "dev": "queries.csv", "heldout": "heldout_queries.csv", "script": "scripts/search.py"})
    return _plan(root)


def test_i1_draft_contains_exactly_the_confirmed_candidates(tmp_path):
    plan = _mixed_project(tmp_path / "repo")
    assert len(plan.candidates) >= 2
    confirmed = [c for c in plan.candidates if c.dataset == "data/dev.csv"]
    assert len(confirmed) == 1

    draft = write_draft(confirmed, "repo", tmp_path / "home")
    text = draft.read_text(encoding="utf-8")
    assert "data/dev.csv" in text
    assert "queries.csv" not in text and "heldout_queries" not in text, "unconfirmed candidates must not appear"


def test_i2_no_confirmed_candidates_writes_no_draft(tmp_path):
    plan = _mixed_project(tmp_path / "repo")
    assert write_draft((), "repo", tmp_path / "home") is None
    assert not list((tmp_path / "home").rglob("*.toml"))
    assert plan.candidates


def test_i3_confirmed_candidates_must_share_one_recipe_and_corpus(tmp_path):
    plan = _mixed_project(tmp_path / "repo")
    with pytest.raises(ValueError, match="several recipe or corpus groups"):
        write_draft(plan.candidates, "repo", tmp_path / "home")


def test_i4_non_interactive_init_without_confirm_refuses_and_lists(tmp_path, monkeypatch, capsys):
    build_classification_project(tmp_path / "repo")
    monkeypatch.setattr("sys.stdin.isatty", lambda: False, raising=False)
    code = main(["bench", "init", "--repo", str(tmp_path / "repo")])
    out = capsys.readouterr()
    assert code == 2
    assert "confirmation required" in out.err
    assert "data/dev.csv" in out.out, "the candidates must be listed so the person can choose"
    assert not list((tmp_path / "testagent_home").rglob("*.toml"))


def test_i5_init_with_confirm_writes_only_the_named_candidate(tmp_path, monkeypatch, capsys):
    build_classification_project(tmp_path / "repo")
    monkeypatch.setattr("sys.stdin.isatty", lambda: False, raising=False)
    code = main(["bench", "init", "--repo", str(tmp_path / "repo"), "--confirm", "data/dev.csv"])
    assert code == 0
    drafts = list((tmp_path / "testagent_home").rglob("bench-draft.bench.toml"))
    assert len(drafts) == 1
    text = drafts[0].read_text(encoding="utf-8")
    assert "data/dev.csv" in text
    assert "data/heldout.csv" not in text


def test_i6_init_with_unknown_confirm_path_is_an_input_error(tmp_path, monkeypatch, capsys):
    build_classification_project(tmp_path / "repo")
    monkeypatch.setattr("sys.stdin.isatty", lambda: False, raising=False)
    code = main(["bench", "init", "--repo", str(tmp_path / "repo"), "--confirm", "data/not_there.csv"])
    assert code == 2
    assert "not a proposed candidate" in capsys.readouterr().err


def test_i7_interactive_answers_decide_each_candidate(tmp_path, monkeypatch, capsys):
    build_classification_project(tmp_path / "repo")
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    answers = iter(["n", "n"])  # reject every proposed candidate
    monkeypatch.setattr(builtins, "input", lambda _prompt="": next(answers))
    code = main(["bench", "init", "--repo", str(tmp_path / "repo")])
    assert code == 1, "rejecting every candidate must write no draft"
    assert not list((tmp_path / "testagent_home").rglob("*.toml"))


def test_i8_input_ending_at_a_prompt_is_a_refusal_not_a_crash(tmp_path, monkeypatch, capsys):
    build_classification_project(tmp_path / "repo")
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)

    def closed(_prompt=""):
        raise EOFError

    monkeypatch.setattr(builtins, "input", closed)
    code = main(["bench", "init", "--repo", str(tmp_path / "repo")])
    assert code == 2
    assert "confirmation required" in capsys.readouterr().err
    assert not list((tmp_path / "testagent_home").rglob("*.toml"))
