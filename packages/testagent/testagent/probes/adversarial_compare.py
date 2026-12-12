"""On-demand Side-by-Side Adversarial Verifier enforcing oracle evidence citation (v1.3 P2, FR5)."""

from __future__ import annotations

import json
import time
from collections.abc import Sequence
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from testagent.contracts import (
    AuditBlocked,
    BudgetExceeded,
    EgressDenied,
    ModelGatewayError,
    ModelTask,
    PolicySkip,
    Tier,
)
from testagent.gateway.router import TieredRouter
from testagent.jsonparse import parse_json_with_diagnostic
from testagent.store import FindingsStore
from testagent.targets.triage import RigorLevel

AdversarialVerdictCode = Literal[
    "candidate_a_preferred",
    "candidate_b_preferred",
    "both_flawed",
    "inconclusive",
    "skipped_by_policy",
    "denied_by_sovereignty_tier",
]

_DECISIVE_VERDICTS = frozenset({"candidate_a_preferred", "candidate_b_preferred", "both_flawed"})


class CandidateArtifact(BaseModel):
    """Sanitized candidate summary passed into side-by-side adversarial evaluation."""

    model_config = ConfigDict(extra="forbid")

    label: Literal["A", "B"]
    candidate_hash: str
    summary_metrics: dict[str, Any] = Field(default_factory=dict)
    cited_oracles: list[str] = Field(default_factory=list)


class AdversarialComparisonResult(BaseModel):
    """Structured zero-content outcome of a Side-by-Side Adversarial Verifier invocation."""

    model_config = ConfigDict(extra="forbid")

    comparison_id: str
    verdict_code: AdversarialVerdictCode
    flaw_tags: list[str] = Field(default_factory=list)
    valid_citations: list[str] = Field(default_factory=list)
    unsubstantiated_claims: int = 0
    model_tier: int = 0
    latency_ms: float = 0.0
    tokens_in: int = 0
    tokens_out: int = 0
    recorded_dead_ends: list[str] = Field(default_factory=list)


def _persist_comparison(
    store: FindingsStore | None,
    *,
    run_id: str,
    candidate_hashes: Sequence[str],
    verdict_code: AdversarialVerdictCode,
    flaw_tags: Sequence[str],
    model_tier: int,
    latency_ms: float,
    tokens_in: int,
    tokens_out: int,
) -> str:
    if store is None:
        return "cmp_unpersisted"
    return store.record_adversarial_comparison(
        run_id=run_id,
        candidate_hashes=candidate_hashes,
        verdict_code=verdict_code,
        flaw_tags=flaw_tags,
        model_tier=model_tier,
        latency_ms=latency_ms,
        tokens_in=tokens_in,
        tokens_out=tokens_out,
    )


def run_side_by_side_comparison(
    *,
    target: str,
    run_id: str,
    finding_fingerprint: str,
    candidate_a: CandidateArtifact,
    candidate_b: CandidateArtifact,
    allowed_oracle_refs: Sequence[str],
    rigor: RigorLevel,
    router: TieredRouter | None,
    store: FindingsStore | None = None,
    min_tier: Tier = Tier.T0_LOCAL,
    max_tier: Tier = Tier.T0_LOCAL,
    context_hash: str = "",
    oracle_id: str = "",
    commit_sha: str = "HEAD",
) -> AdversarialComparisonResult:
    """Compare two candidates under a guilty-until-proven-by-oracle contract (on-demand only)."""
    cand_hashes = [candidate_a.candidate_hash, candidate_b.candidate_hash]
    if rigor == "prototype" or router is None:
        cid = _persist_comparison(
            store,
            run_id=run_id,
            candidate_hashes=cand_hashes,
            verdict_code="skipped_by_policy",
            flaw_tags=["prototype_or_no_router"],
            model_tier=int(max_tier),
            latency_ms=0.0,
            tokens_in=0,
            tokens_out=0,
        )
        return AdversarialComparisonResult(
            comparison_id=cid,
            verdict_code="skipped_by_policy",
            flaw_tags=["prototype_or_no_router"],
            model_tier=int(max_tier),
        )

    allowed_set = {str(ref).strip() for ref in allowed_oracle_refs if str(ref).strip()}
    prompt = (
        f"Adversarial Side-by-Side Audit for target={target}, finding={finding_fingerprint}.\n"
        "Assume BOTH candidates are flawed until proven strictly against observed oracle references.\n"
        f"Allowed oracle references: {json.dumps(sorted(allowed_set))}\n"
        f"Candidate A: {json.dumps(candidate_a.model_dump(mode='json'), sort_keys=True)}\n"
        f"Candidate B: {json.dumps(candidate_b.model_dump(mode='json'), sort_keys=True)}\n\n"
        'Respond strictly with JSON: {"verdict": "candidate_a_preferred"|"candidate_b_preferred"|'
        '"both_flawed"|"inconclusive", "flaw_tags": ["..."], "cited_oracles": ["..."]}'
    )
    task = ModelTask(
        role="review",
        system=(
            "You are an adversarial verifier. Cite only exact observed oracle references; "
            "if both candidates share flaws or lack conclusive proof, choose both_flawed or inconclusive. "
            "Output strict JSON only."
        ),
        prompt=prompt,
        json_schema={"type": "object"},
        min_tier=min_tier,
    )

    t0 = time.perf_counter()
    try:
        res = router.invoke(task, max_tier=max_tier)
    except PolicySkip:
        lat = round((time.perf_counter() - t0) * 1000.0, 2)
        cid = _persist_comparison(
            store,
            run_id=run_id,
            candidate_hashes=cand_hashes,
            verdict_code="skipped_by_policy",
            flaw_tags=["policy_skip"],
            model_tier=int(max_tier),
            latency_ms=lat,
            tokens_in=0,
            tokens_out=0,
        )
        return AdversarialComparisonResult(
            comparison_id=cid,
            verdict_code="skipped_by_policy",
            flaw_tags=["policy_skip"],
            model_tier=int(max_tier),
            latency_ms=lat,
        )
    except (EgressDenied, AuditBlocked):
        lat = round((time.perf_counter() - t0) * 1000.0, 2)
        cid = _persist_comparison(
            store,
            run_id=run_id,
            candidate_hashes=cand_hashes,
            verdict_code="denied_by_sovereignty_tier",
            flaw_tags=["sovereignty_denied"],
            model_tier=int(max_tier),
            latency_ms=lat,
            tokens_in=0,
            tokens_out=0,
        )
        return AdversarialComparisonResult(
            comparison_id=cid,
            verdict_code="denied_by_sovereignty_tier",
            flaw_tags=["sovereignty_denied"],
            model_tier=int(max_tier),
            latency_ms=lat,
        )
    except (BudgetExceeded, ModelGatewayError) as exc:
        lat = round((time.perf_counter() - t0) * 1000.0, 2)
        tag = type(exc).__name__.lower()
        cid = _persist_comparison(
            store,
            run_id=run_id,
            candidate_hashes=cand_hashes,
            verdict_code="inconclusive",
            flaw_tags=[tag],
            model_tier=int(max_tier),
            latency_ms=lat,
            tokens_in=0,
            tokens_out=0,
        )
        return AdversarialComparisonResult(
            comparison_id=cid,
            verdict_code="inconclusive",
            flaw_tags=[tag],
            model_tier=int(max_tier),
            latency_ms=lat,
        )

    lat = round((time.perf_counter() - t0) * 1000.0, 2)
    parsed, diag = parse_json_with_diagnostic(res.text, required_keys=("verdict",))
    if not diag.ok or parsed is None:
        cid = _persist_comparison(
            store,
            run_id=run_id,
            candidate_hashes=cand_hashes,
            verdict_code="inconclusive",
            flaw_tags=[f"invalid_json:{diag.failure_kind}"],
            model_tier=int(res.tier),
            latency_ms=lat,
            tokens_in=res.tokens_in,
            tokens_out=res.tokens_out,
        )
        return AdversarialComparisonResult(
            comparison_id=cid,
            verdict_code="inconclusive",
            flaw_tags=[f"invalid_json:{diag.failure_kind}"],
            model_tier=int(res.tier),
            latency_ms=lat,
            tokens_in=res.tokens_in,
            tokens_out=res.tokens_out,
        )

    raw_verdict = str(parsed.get("verdict") or "").strip()
    verdict: AdversarialVerdictCode = (
        raw_verdict if raw_verdict in _DECISIVE_VERDICTS else "inconclusive"  # type: ignore[assignment]
    )
    flaw_tags = sorted({str(t).strip() for t in (parsed.get("flaw_tags") or []) if str(t).strip()})
    raw_cites = [str(c).strip() for c in (parsed.get("cited_oracles") or []) if str(c).strip()]

    valid_cites = [c for c in raw_cites if c in allowed_set]
    bad_cites = [c for c in raw_cites if c not in allowed_set]
    if bad_cites and "unsubstantiated_claim" not in flaw_tags:
        flaw_tags.append("unsubstantiated_claim")

    if verdict in ("candidate_a_preferred", "candidate_b_preferred") and not valid_cites:
        verdict = "inconclusive"
        if "missing_oracle_evidence" not in flaw_tags:
            flaw_tags.append("missing_oracle_evidence")

    recorded_dead_ends: list[str] = []
    if verdict == "both_flawed" and store is not None and context_hash:
        eff_oracle = oracle_id or (valid_cites[0] if valid_cites else "adversarial_compare")
        for cand_hash in cand_hashes:
            aid = store.record_dead_end(
                finding_fingerprint=finding_fingerprint,
                hypothesis_hash=cand_hash,
                context_hash=context_hash,
                oracle_id=eff_oracle,
                failure_taxonomy="adversarial_both_flawed",
                commit_sha=commit_sha,
                run_id=run_id,
            )
            recorded_dead_ends.append(aid)

    cid = _persist_comparison(
        store,
        run_id=run_id,
        candidate_hashes=cand_hashes,
        verdict_code=verdict,
        flaw_tags=flaw_tags,
        model_tier=int(res.tier),
        latency_ms=lat,
        tokens_in=res.tokens_in,
        tokens_out=res.tokens_out,
    )
    return AdversarialComparisonResult(
        comparison_id=cid,
        verdict_code=verdict,
        flaw_tags=flaw_tags,
        valid_citations=valid_cites,
        unsubstantiated_claims=len(bad_cites),
        model_tier=int(res.tier),
        latency_ms=lat,
        tokens_in=res.tokens_in,
        tokens_out=res.tokens_out,
        recorded_dead_ends=recorded_dead_ends,
    )
