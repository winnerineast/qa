"""Shared recipe types (DESIGN.md sections 49 and 52)."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class PatternRule:
    """A structural pattern a dataset must match to be proposed for a recipe.

    ``requires`` names predicates the planner evaluates: ``id`` (an identifier column),
    ``text`` (a free-text column), ``categorical`` (a label column), and
    ``reference_to_text`` (a column that references an id in a file that carries text).
    """

    recipe_name: str
    case_type: str
    requires: tuple[str, ...]


@dataclass(frozen=True)
class ScoreOutcome:
    """Rich scoring outcome returned by recipes that track sub-metrics beyond binary correctness."""

    correct: bool
    sub_metrics: dict[str, float | int | bool] = field(default_factory=dict)


def coerce_score_outcome(raw: bool | ScoreOutcome) -> ScoreOutcome:
    """Normalize either a legacy boolean scorer result or a ``ScoreOutcome``."""
    if isinstance(raw, ScoreOutcome):
        return raw
    return ScoreOutcome(correct=bool(raw))
