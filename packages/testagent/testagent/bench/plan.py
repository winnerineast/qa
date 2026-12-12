"""Planner: maps a ProjectProfile to candidate benchmarks (DESIGN.md section 51, D-4).

Rule tables live in recipes. The planner evaluates each declared pattern rule
against discovered structure and returns every match with its evidence. When
nothing matches, it returns an abstain record listing the signals it checked.
It never invents a candidate and never selects one silently when several match.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from testagent.bench.discover import (
    KIND_CATEGORICAL,
    KIND_ID,
    KIND_REFERENCE,
    KIND_TEXT,
    DatasetInfo,
    ProjectProfile,
)
from testagent.bench.recipes.registry import latest_recipe_pin, planning_rules

PREDICATES = ("id", "text", "categorical", "reference_to_text")


@dataclass(frozen=True)
class CandidatePlan:
    dataset: str  # relative path of the dataset the cases run on
    case_type: str
    recipe: str  # pinned, e.g. "retrieval.recall_at_k@1"
    evidence_kinds: tuple[str, ...]
    id_column: str
    query_column: str
    gold_column: str
    corpus: str
    corpus_id_column: str
    corpus_text_column: str
    dataset_sha256: str
    corpus_sha256: str


@dataclass(frozen=True)
class AbstainRecord:
    reason: str
    signals_checked: tuple[str, ...] = ()


@dataclass(frozen=True)
class PlanResult:
    candidates: tuple[CandidatePlan, ...] = ()
    abstain: AbstainRecord | None = None
    ambiguous: bool = False
    evidence: dict[str, Any] = field(default_factory=dict)


def _first(dataset: DatasetInfo, kind: str) -> str | None:
    for column in dataset.columns:
        if column.kind == kind:
            return column.name
    return None


def _rule_match(dataset: DatasetInfo, rule: Any, profile: ProjectProfile) -> CandidatePlan | None:
    unknown = sorted(set(rule.requires) - set(PREDICATES))
    if unknown:
        raise ValueError(f"pattern rule for {rule.recipe_name!r} uses unknown predicate(s): {unknown}")

    id_column = _first(dataset, KIND_ID)
    query_column = _first(dataset, KIND_TEXT)
    label_column = _first(dataset, KIND_CATEGORICAL)
    reference_hits: list[tuple[str, DatasetInfo]] = []
    for column in dataset.columns:
        if column.kind != KIND_REFERENCE or column.reference is None:
            continue
        target = profile.dataset(column.reference[0])
        if target is not None and _first(target, KIND_TEXT) and _first(target, KIND_ID):
            reference_hits.append((column.name, target))

    facts = {
        "id": id_column is not None,
        "text": query_column is not None,
        "categorical": label_column is not None,
        "reference_to_text": bool(reference_hits),
    }
    if not all(facts[name] for name in rule.requires):
        return None

    if "reference_to_text" in rule.requires:
        gold_column, corpus = reference_hits[0]
        corpus_path, corpus_sha, corpus_id, corpus_text = (
            corpus.path,
            corpus.sha256,
            str(_first(corpus, KIND_ID)),
            str(_first(corpus, KIND_TEXT)),
        )
    else:
        gold_column = str(label_column)
        corpus_path = corpus_sha = corpus_id = corpus_text = ""
    return CandidatePlan(
        dataset=dataset.path,
        case_type=rule.case_type,
        recipe=latest_recipe_pin(rule.recipe_name),
        evidence_kinds=tuple(rule.requires),
        id_column=str(id_column),
        query_column=str(query_column),
        gold_column=gold_column,
        corpus=corpus_path,
        corpus_id_column=corpus_id,
        corpus_text_column=corpus_text,
        dataset_sha256=dataset.sha256,
        corpus_sha256=corpus_sha,
    )


def plan_benchmarks(profile: ProjectProfile) -> PlanResult:
    """Return every candidate benchmark with evidence, or an explicit abstain."""
    rules = planning_rules()
    candidates: list[CandidatePlan] = []
    for dataset in sorted(profile.datasets, key=lambda d: d.path):
        for rule in rules:
            match = _rule_match(dataset, rule, profile)
            if match is not None:
                candidates.append(match)

    evidence = {
        "datasets_scanned": len(profile.datasets),
        "patterns_checked": len(rules),
    }
    if not candidates:
        return PlanResult(
            candidates=(),
            abstain=AbstainRecord(
                reason="no dataset satisfies a registered pattern rule",
                signals_checked=(
                    f"datasets_scanned={len(profile.datasets)}",
                    f"patterns_checked={len(rules)}",
                    f"test_runners={','.join(profile.test_runners) or 'none'}",
                    f"unreadable_files={len(profile.skipped)}",
                ),
            ),
            ambiguous=False,
            evidence=evidence,
        )
    return PlanResult(
        candidates=tuple(candidates),
        abstain=None,
        ambiguous=len(candidates) > 1,
        evidence=evidence,
    )
