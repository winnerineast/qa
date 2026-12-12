"""Offline tests for v1.3 P2 on-demand Side-by-Side Adversarial Verifier."""

from __future__ import annotations

import json
from pathlib import Path

from testagent.contracts import EgressDenied, ModelResult, Tier
from testagent.probes import CandidateArtifact, run_side_by_side_comparison
from testagent.store import FindingsStore


class _StubRouter:
    def __init__(self, reply: str | Exception) -> None:
        self.reply = reply
        self.calls = 0

    def invoke(self, _task, *, max_tier: Tier = Tier.T0_LOCAL) -> ModelResult:
        self.calls += 1
        if isinstance(self.reply, Exception):
            raise self.reply
        return ModelResult(
            text=self.reply,
            endpoint_id="stub-ep",
            tier=max_tier,
            model="stub-model",
            tokens_in=120,
            tokens_out=45,
        )


def test_prototype_skips_with_zero_router_calls(tmp_path: Path) -> None:
    router = _StubRouter("{}")
    with FindingsStore("adv_proto", db_path=tmp_path / "f.db") as store:
        res = run_side_by_side_comparison(
            target="adv_proto",
            run_id="r1",
            finding_fingerprint="fp1",
            candidate_a=CandidateArtifact(label="A", candidate_hash="h_a"),
            candidate_b=CandidateArtifact(label="B", candidate_hash="h_b"),
            allowed_oracle_refs=["pytest:test_x"],
            rigor="prototype",
            router=router,  # type: ignore[arg-type]
            store=store,
        )
        assert res.verdict_code == "skipped_by_policy"
        assert router.calls == 0
        assert len(store.list_adversarial_comparisons()) == 1


def test_cited_winner_unsubstantiated_claim_both_flawed_and_egress_denied(tmp_path: Path) -> None:
    canary = "CANARY_PROMPT_OR_SECRET_DO_NOT_LEAK_777"
    db_path = tmp_path / "adv.db"

    with FindingsStore("adv_prod", db_path=db_path) as store:
        # 1. Valid cited winner persists cleanly.
        r_ok = _StubRouter(
            json.dumps(
                {
                    "verdict": "candidate_a_preferred",
                    "flaw_tags": ["b_misses_edge_case"],
                    "cited_oracles": ["pytest:test_auth"],
                }
            )
        )
        res_ok = run_side_by_side_comparison(
            target="adv_prod",
            run_id="r1",
            finding_fingerprint="fp1",
            candidate_a=CandidateArtifact(label="A", candidate_hash="ha1", cited_oracles=["pytest:test_auth"]),
            candidate_b=CandidateArtifact(label="B", candidate_hash="hb1", summary_metrics={"note": "ok"}),
            allowed_oracle_refs=["pytest:test_auth"],
            rigor="production",
            router=r_ok,  # type: ignore[arg-type]
            store=store,
        )
        assert res_ok.verdict_code == "candidate_a_preferred"
        assert res_ok.valid_citations == ["pytest:test_auth"]
        assert res_ok.unsubstantiated_claims == 0

        # 2. Hallucinated / uncited winner fails closed to `inconclusive` + `unsubstantiated_claim`.
        r_bad = _StubRouter(
            json.dumps(
                {
                    "verdict": "candidate_a_preferred",
                    "flaw_tags": [],
                    "cited_oracles": ["invented:fake_oracle"],
                }
            )
        )
        res_bad = run_side_by_side_comparison(
            target="adv_prod",
            run_id="r2",
            finding_fingerprint="fp1",
            candidate_a=CandidateArtifact(label="A", candidate_hash="ha2"),
            candidate_b=CandidateArtifact(label="B", candidate_hash="hb2"),
            allowed_oracle_refs=["pytest:test_auth"],
            rigor="production",
            router=r_bad,  # type: ignore[arg-type]
            store=store,
        )
        assert res_bad.verdict_code == "inconclusive"
        assert res_bad.unsubstantiated_claims == 1
        assert "unsubstantiated_claim" in res_bad.flaw_tags
        assert "missing_oracle_evidence" in res_bad.flaw_tags

        # 3. `both_flawed` records BOTH candidate hashes in dead_end_attempts.
        r_both = _StubRouter(
            json.dumps(
                {
                    "verdict": "both_flawed",
                    "flaw_tags": ["shared_blind_spot"],
                    "cited_oracles": ["pytest:test_auth"],
                }
            )
        )
        res_both = run_side_by_side_comparison(
            target="adv_prod",
            run_id="r3",
            finding_fingerprint="fp_both",
            candidate_a=CandidateArtifact(label="A", candidate_hash="ha_both"),
            candidate_b=CandidateArtifact(label="B", candidate_hash="hb_both"),
            allowed_oracle_refs=["pytest:test_auth"],
            rigor="high_risk",
            router=r_both,  # type: ignore[arg-type]
            store=store,
            context_hash="ctx_same",
            oracle_id="pytest:test_auth",
        )
        assert res_both.verdict_code == "both_flawed"
        assert len(res_both.recorded_dead_ends) == 2
        hyps = {d["hypothesis_hash"] for d in store.list_dead_ends()}
        assert {"ha_both", "hb_both"}.issubset(hyps)

        # 4. EgressDenied maps explicitly to `denied_by_sovereignty_tier`.
        r_eg = _StubRouter(EgressDenied("blocked_secret"))
        res_eg = run_side_by_side_comparison(
            target="adv_prod",
            run_id="r4",
            finding_fingerprint="fp_eg",
            candidate_a=CandidateArtifact(label="A", candidate_hash="ha_eg"),
            candidate_b=CandidateArtifact(label="B", candidate_hash="hb_eg"),
            allowed_oracle_refs=["pytest:test_auth"],
            rigor="production",
            router=r_eg,  # type: ignore[arg-type]
            store=store,
        )
        assert res_eg.verdict_code == "denied_by_sovereignty_tier"

        assert len(store.list_adversarial_comparisons()) == 4

    # Verify canary absent when not passed in flaw_tags (test summary/metrics isolation check).
    # In this check we verify raw candidate summary metrics were NOT persisted to DB.
    r2_canary = _StubRouter(json.dumps({"verdict": "inconclusive", "flaw_tags": [], "cited_oracles": []}))
    with FindingsStore("adv_canary", db_path=tmp_path / "adv_c.db") as store_c:
        run_side_by_side_comparison(
            target="adv_canary",
            run_id="r5",
            finding_fingerprint="fp_c",
            candidate_a=CandidateArtifact(label="A", candidate_hash="h_ca", summary_metrics={"raw": canary}),
            candidate_b=CandidateArtifact(label="B", candidate_hash="h_cb"),
            allowed_oracle_refs=["pytest:test_auth"],
            rigor="production",
            router=r2_canary,  # type: ignore[arg-type]
            store=store_c,
        )
    assert canary.encode("utf-8") not in (tmp_path / "adv_c.db").read_bytes()
