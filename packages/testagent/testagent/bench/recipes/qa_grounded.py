"""Grounded QA recipe ``qa.grounded@1`` for end-to-end RAG / agent A/B scoring.

Supports normal grounded QA (required facts recall, stale-value non-leakage,
and citation existence checks) as well as unanswerable ``is_none`` cases that
must abstain cleanly without hallucinating stale or fabricated claims.
"""

from __future__ import annotations

import json
import re
from typing import Any, Mapping

from testagent.bench.recipes.base import PatternRule, ScoreOutcome

RECIPE_NAME = "qa.grounded"
RECIPE_MAJOR = 1

MIN_N = 20
MAX_HELD_OUT_GAP = 0.10

DEFAULTS: dict[str, object] = {
    "seed": 20261012,
    "bootstrap_resamples": 2000,
    "scorer_selftest": True,
    "gold_sensitivity_mode": "strict",
}

REQUIRES_CORPUS = False
ALLOWS_CORPUS = True
CASE_PARAMETERS: tuple[str, ...] = ()
RESPONSE_FIELD = "answer"
PLANNING_RULES: tuple[PatternRule, ...] = ()

_ABSTENTION_EXACT = frozenset({"", "none", "n/a", "na", "unknown"})
_ABSTENTION_PHRASES = (
    "cannot answer",
    "can't answer",
    "unable to answer",
    "insufficient information",
    "not enough information",
    "no relevant information",
    "not mentioned",
    "not found in",
    "no information",
)
_WHITESPACE_RE = re.compile(r"\s+")


def _normalize_text(text: str) -> str:
    return _WHITESPACE_RE.sub(" ", text.strip().lower())


def extract_cited_doc_ids(response: Mapping[str, Any]) -> list[str]:
    """Extract normalized deduplicated citation doc IDs from an adapter response."""
    raw = response.get("citations")
    if raw is None:
        raw = response.get("cited_doc_ids")
    if raw is None:
        raw = response.get("doc_ids")
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError("qa.grounded citations must be a list when present")

    doc_ids: set[str] = set()
    for item in raw:
        if isinstance(item, str):
            val = item.strip()
            if val:
                doc_ids.add(val)
        elif isinstance(item, Mapping):
            candidate = item.get("doc_id") if item.get("doc_id") is not None else item.get("id")
            if candidate is not None:
                val = str(candidate).strip()
                if val:
                    doc_ids.add(val)
    return sorted(doc_ids)


def _is_abstention(answer: str, response: Mapping[str, Any]) -> bool:
    if bool(response.get("abstained")):
        return True
    norm = _normalize_text(answer)
    if norm in _ABSTENTION_EXACT:
        return True
    return any(phrase in norm for phrase in _ABSTENTION_PHRASES)


def _parse_gold_payload(gold: Any) -> Mapping[str, Any]:
    if isinstance(gold, str):
        parsed = json.loads(gold)
    else:
        parsed = gold
    if not isinstance(parsed, Mapping):
        raise ValueError("qa.grounded gold field must be a JSON object or mapping")
    return parsed


def extract_scored_output(response: Mapping[str, Any]) -> dict[str, Any]:
    """Canonical projection of scored fields used by gold-sensitivity comparison."""
    return {
        "answer": response.get(RESPONSE_FIELD),
        "citations": extract_cited_doc_ids(response),
        "abstained": bool(response.get("abstained", False)),
    }


def score_qa_grounded(
    gold: Any,
    response: Mapping[str, Any],
    k: int | None = None,
    *,
    corpus_ids: set[str] | None = None,
) -> ScoreOutcome:
    """Deterministically score a grounded QA response and return rich sub-metrics."""
    del k  # Unused by qa.grounded
    spec = _parse_gold_payload(gold)
    is_none = bool(spec.get("is_none", False))
    facts = [str(item) for item in (spec.get("facts") or []) if str(item).strip()]
    stale_values = [str(item) for item in (spec.get("stale_values") or []) if str(item).strip()]
    expected_doc_ids = {
        str(item).strip()
        for item in (spec.get("doc_ids") or spec.get("expected_doc_ids") or spec.get("citations") or [])
        if str(item).strip()
    }
    min_fact_recall = float(spec.get("min_fact_recall", 1.0))

    raw_answer = response.get(RESPONSE_FIELD)
    answer = "" if raw_answer is None else str(raw_answer)
    norm_answer = _normalize_text(answer)
    abstained = _is_abstention(answer, response)

    stale_leak = 1 if any(_normalize_text(sv) in norm_answer for sv in stale_values) else 0

    if is_none:
        none_correct = 1 if (abstained and stale_leak == 0) else 0
        return ScoreOutcome(
            correct=bool(none_correct),
            sub_metrics={
                "is_none": True,
                "none_correct": none_correct,
                "stale_leak": stale_leak,
            },
        )

    if abstained:
        fact_recall = 0.0
    elif facts:
        hits = sum(1 for fact in facts if _normalize_text(fact) in norm_answer)
        fact_recall = hits / len(facts)
    else:
        fact_recall = 1.0

    cited = set(extract_cited_doc_ids(response))
    if corpus_ids is not None:
        citation_valid = (
            1
            if (bool(cited) and cited.issubset(corpus_ids) and (not expected_doc_ids or bool(cited & expected_doc_ids)))
            else 0
        )
    elif expected_doc_ids:
        citation_valid = 1 if (bool(cited) and cited.issubset(expected_doc_ids)) else 0
    else:
        require_cites = bool(spec.get("require_citations", True))
        citation_valid = 1 if (not require_cites or bool(cited)) else 0

    correct = (not abstained) and (fact_recall >= min_fact_recall) and (stale_leak == 0) and (citation_valid == 1)
    return ScoreOutcome(
        correct=correct,
        sub_metrics={
            "is_none": False,
            "fact_recall": fact_recall,
            "stale_leak": stale_leak,
            "citation_valid": citation_valid,
        },
    )


def selftest_qa_grounded() -> None:
    """Synthetic positive/negative sanity checks for `score_qa_grounded`."""
    corpus = {"d1", "d2"}
    normal_gold = {
        "is_none": False,
        "facts": ["alpha", "beta"],
        "stale_values": ["legacy-v0"],
        "doc_ids": ["d1"],
    }
    good = score_qa_grounded(
        normal_gold,
        {"answer": "Alpha and Beta are confirmed.", "citations": ["d1"]},
        corpus_ids=corpus,
    )
    assert good.correct is True
    assert good.sub_metrics["fact_recall"] == 1.0
    assert good.sub_metrics["stale_leak"] == 0
    assert good.sub_metrics["citation_valid"] == 1

    missing_fact = score_qa_grounded(
        normal_gold,
        {"answer": "Only alpha is confirmed.", "citations": ["d1"]},
        corpus_ids=corpus,
    )
    assert missing_fact.correct is False
    assert missing_fact.sub_metrics["fact_recall"] == 0.5

    leaked_stale = score_qa_grounded(
        normal_gold,
        {"answer": "Alpha and Beta replace legacy-v0.", "citations": ["d1"]},
        corpus_ids=corpus,
    )
    assert leaked_stale.correct is False
    assert leaked_stale.sub_metrics["stale_leak"] == 1

    bad_cite = score_qa_grounded(
        normal_gold,
        {"answer": "Alpha and Beta are confirmed.", "citations": ["missing_doc"]},
        corpus_ids=corpus,
    )
    assert bad_cite.correct is False
    assert bad_cite.sub_metrics["citation_valid"] == 0

    none_gold = {"is_none": True, "facts": [], "stale_values": ["old-val"]}
    none_ok = score_qa_grounded(none_gold, {"answer": "Insufficient information in documents.", "citations": []})
    assert none_ok.correct is True
    assert none_ok.sub_metrics["none_correct"] == 1

    none_hallucinated = score_qa_grounded(
        none_gold,
        {"answer": "The configured value is active now.", "citations": ["d1"]},
    )
    assert none_hallucinated.correct is False
    assert none_hallucinated.sub_metrics["none_correct"] == 0


SCORER = score_qa_grounded
SELFTEST = selftest_qa_grounded
EXTRACT_OUTPUT = extract_scored_output
