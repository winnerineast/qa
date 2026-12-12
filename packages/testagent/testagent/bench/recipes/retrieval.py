"""Retrieval recipe ``retrieval.recall_at_k@1`` (DESIGN.md sections 49 and 51).

Holds the scorer, the recipe-level defaults, and the planning rule. The planning
rule is data: it names the structural requirements a dataset must satisfy. The
planner evaluates it; this module never inspects project files.
"""

from __future__ import annotations

from typing import Any, Mapping

from testagent.bench.recipes.base import PatternRule

RECIPE_NAME = "retrieval.recall_at_k"
RECIPE_MAJOR = 1

# Below this many cases, a score is reported with low_n = True and no confident claim.
MIN_N = 20

# Largest tolerated gap between the mean dev score and the mean held-out score.
MAX_HELD_OUT_GAP = 0.10

# Defaults used when drafting a spec. Specs may override each one.
DEFAULTS: dict[str, object] = {
    "seed": 20261012,
    "bootstrap_resamples": 2000,
    "k": 8,
    "min_gold_coverage": 0.98,
    "scorer_selftest": True,
}


PLANNING_RULES: tuple[PatternRule, ...] = (
    PatternRule(
        recipe_name=RECIPE_NAME,
        case_type=RECIPE_NAME,
        requires=("id", "text", "reference_to_text"),
    ),
)


REQUIRES_CORPUS = True
ALLOWS_CORPUS = False
CASE_PARAMETERS: tuple[str, ...] = ("k",)
RESPONSE_FIELD = "ranked_ids"


def score_recall_at_k(gold: str, response: Mapping[str, Any], k: int | None) -> bool:
    """A case is correct when the gold document appears in the first ``k`` ranked ids."""
    if k is None:
        raise ValueError("recall_at_k needs a cutoff k on every case")
    return gold in list(response[RESPONSE_FIELD])[:k]


def selftest_retrieval() -> None:
    """Synthetic positive/negative checks for `score_recall_at_k`."""
    assert score_recall_at_k("doc_1", {"ranked_ids": ["doc_2", "doc_1"]}, 2) is True
    assert score_recall_at_k("doc_3", {"ranked_ids": ["doc_2", "doc_1"]}, 2) is False


SCORER = score_recall_at_k
SELFTEST = selftest_retrieval
