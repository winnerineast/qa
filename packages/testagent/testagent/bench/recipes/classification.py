"""Classification recipe ``classification.accuracy@1`` (DESIGN.md section 52).

A dataset pairs an input text with a gold label. An arm returns a predicted label
for each case id. Correct means the predicted label equals the gold label. No
corpus is involved, so the corpus gates do not apply.
"""

from __future__ import annotations

from typing import Any, Mapping

from testagent.bench.recipes.base import PatternRule

RECIPE_NAME = "classification.accuracy"
RECIPE_MAJOR = 1

MIN_N = 20
MAX_HELD_OUT_GAP = 0.10

DEFAULTS: dict[str, object] = {
    "seed": 20261012,
    "bootstrap_resamples": 2000,
    "scorer_selftest": True,
}

REQUIRES_CORPUS = False
ALLOWS_CORPUS = False
CASE_PARAMETERS: tuple[str, ...] = ()
RESPONSE_FIELD = "label"

PLANNING_RULES: tuple[PatternRule, ...] = (
    PatternRule(
        recipe_name=RECIPE_NAME,
        case_type=RECIPE_NAME,
        requires=("id", "text", "categorical"),
    ),
)


def score_exact_label(gold: str, response: Mapping[str, Any], k: int | None) -> bool:
    """Correct when the predicted label equals the gold label. ``k`` is not used by this recipe."""
    return str(response[RESPONSE_FIELD]) == gold


def selftest_classification() -> None:
    """Synthetic positive/negative checks for `score_exact_label`."""
    assert score_exact_label("yes", {"label": "yes"}, None) is True
    assert score_exact_label("yes", {"label": "no"}, None) is False


SCORER = score_exact_label
SELFTEST = selftest_classification
