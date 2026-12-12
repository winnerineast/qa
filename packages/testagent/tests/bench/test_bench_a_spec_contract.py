"""Group A: target spec contract (DESIGN.md section 50)."""

from __future__ import annotations

import pytest

from _harness import valid_spec_text
from testagent.bench.recipes.registry import RecipeVersionError
from testagent.bench.spec import SpecError, load_spec


def _write(tmp_path, text: str):
    path = tmp_path / "retrieval-quality.bench.toml"
    path.write_text(text, encoding="utf-8")
    return path


def test_a1_valid_spec_parses_to_declared_values(tmp_path):
    spec = load_spec(_write(tmp_path, valid_spec_text()))
    assert spec.name == "retrieval-quality"
    assert spec.spec_version == 1
    assert spec.seed == 20261012
    assert spec.bootstrap_resamples == 2000
    assert [c.recipe for c in spec.cases] == ["retrieval.recall_at_k@1"]
    assert set(spec.datasets) == {"dev"}
    assert set(spec.arms) == {"under_test"}


def test_a2_unknown_key_raises_and_fills_no_defaults(tmp_path):
    text = valid_spec_text().replace("seed = 20261012", "seed = 20261012\nsurprise = true")
    with pytest.raises(SpecError, match="surprise"):
        load_spec(_write(tmp_path, text))


def test_a3_unregistered_recipe_major_raises(tmp_path):
    text = valid_spec_text().replace("retrieval.recall_at_k@1", "retrieval.recall_at_k@2")
    with pytest.raises(RecipeVersionError, match="retrieval.recall_at_k"):
        load_spec(_write(tmp_path, text))


@pytest.mark.parametrize(
    "old,new",
    [
        ("seed = 20261012", "seed = 20261013"),
        ("bootstrap_resamples = 2000", "bootstrap_resamples = 2001"),
        ('command = ["python", "scripts/search.py"]', 'command = ["python", "scripts/other.py"]'),
        ('sha256 = "' + "0" * 64 + '"', 'sha256 = "' + "1" * 64 + '"'),
        ("k = 8", "k = 9"),
    ],
)
def test_a4_spec_hash_changes_on_every_single_field_edit(tmp_path, old, new):
    base = load_spec(_write(tmp_path, valid_spec_text())).spec_hash()
    again = load_spec(_write(tmp_path, valid_spec_text())).spec_hash()
    assert base == again, "hash must be stable across reads of the same spec"

    edited_text = valid_spec_text().replace(old, new)
    assert edited_text != valid_spec_text(), "mutation anchor must exist in the spec text"
    edited = load_spec(_write(tmp_path, edited_text)).spec_hash()
    assert edited != base
