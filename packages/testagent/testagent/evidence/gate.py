"""Fail-closed evidence gate enforcing code locations, cross-family judge >= 0.7, and dedup."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict

from testagent.contracts import (
    AuditBlocked,
    BudgetExceeded,
    EgressDenied,
    Evidence,
    Finding,
    ModelGatewayError,
    ModelTask,
    PolicySkip,
    Tier,
)
from testagent.gateway.router import TieredRouter
from testagent.jsonparse import parse_json_with_diagnostic
from testagent.privacy.rehydrate import Rehydrator

_STATUS_RANK = {"proven": 0, "corroborated": 1, "unconfirmed": 2}
_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


class GateSummary(BaseModel):
    """Aggregate statistics from EvidenceGate evaluation."""

    model_config = ConfigDict(extra="forbid")

    accepted: int = 0
    proven: int = 0
    corroborated: int = 0
    dropped_bad_location: int = 0
    dropped_uncorroborated: int = 0
    deduped: int = 0


def verify_location(finding: Finding, exec_dir: Path) -> bool:
    """Return True if finding points to an existing file and valid line range in `exec_dir`."""
    if finding.path is None:
        return finding.status == "proven"
    target = exec_dir / finding.path
    if not target.is_file():
        return False
    if finding.line_start is None:
        return True
    try:
        line_count = len(target.read_text(encoding="utf-8", errors="replace").splitlines())
    except OSError:
        return False
    if line_count == 0:
        return finding.line_start == 1 and (finding.line_end is None or finding.line_end == 1)
    if finding.line_start < 1 or finding.line_start > line_count:
        return False
    if finding.line_end is not None and (finding.line_end < finding.line_start or finding.line_end > line_count):
        return False
    return True


def _dedupe_findings(items: list[Finding]) -> tuple[list[Finding], int]:
    """Deduplicate findings by `(path, line_start, category, rule_id)` keeping strongest evidence."""
    kept: dict[tuple[str, int, str, str], Finding] = {}
    deduped = 0
    for f in items:
        key = (f.path or "", f.line_start or 0, f.category, f.rule_id or "")
        existing = kept.get(key)
        if existing is None:
            kept[key] = f
            continue
        deduped += 1
        f_rank = (_STATUS_RANK.get(f.status, 9), _SEV_RANK.get(f.severity, 9))
        e_rank = (_STATUS_RANK.get(existing.status, 9), _SEV_RANK.get(existing.severity, 9))
        winner, loser = (f, existing) if f_rank < e_rank else (existing, f)
        merged_sources = list(dict.fromkeys([*winner.sources, *loser.sources]))
        merged_evidence = list(winner.evidence)
        seen_ev = {(ev.kind, ev.detail) for ev in merged_evidence}
        for ev in loser.evidence:
            if (ev.kind, ev.detail) not in seen_ev:
                merged_evidence.append(ev)
                seen_ev.add((ev.kind, ev.detail))
        repro = winner.repro or loser.repro
        kept[key] = winner.model_copy(
            update={"sources": merged_sources, "evidence": merged_evidence, "repro": repro}
        )
    return list(kept.values()), deduped


class EvidenceGate:
    """Rejects uncorroborated guesses and invalid locations; promotes cross-family judgments."""

    CORROBORATION_THRESHOLD = 0.7

    def _judge_unconfirmed(
        self,
        finding: Finding,
        *,
        exec_dir: Path,
        router: TieredRouter,
        min_tier: Tier = Tier.T0_LOCAL,
        max_tier: Tier,
        exclude_families: list[str],
        rehydrator: Rehydrator | None,
    ) -> Finding | None:
        if not finding.path:
            return None
        ev_text = "\n".join(ev.detail for ev in finding.evidence[:2])
        prompt = (
            "Evaluate whether the reported software defect is genuinely supported by the attached filtered source file.\n"
            f"Category: {finding.category} | Severity: {finding.severity}\n"
            f"Location: {finding.path}:{finding.line_start or 1}\n"
            f"Title: {finding.title}\n"
            f"Claimed Evidence: {ev_text}\n\n"
            "See the attached filtered source file window centered on the reported line.\n\n"
            'Respond strictly with JSON: {"verdict": "corroborated"|"rejected", '
            '"confidence": 0.0..1.0, "reason": "concise technical justification"}'
        )
        task = ModelTask(
            role="judge",
            system="You are an independent strict code review verifier. Return JSON only.",
            prompt=prompt,
            payload_files=[finding.path],
            json_schema={"type": "object"},
            min_tier=min_tier,
            exclude_families=exclude_families,
            max_file_chars=5000,
            focus_lines={finding.path: finding.line_start or 1},
        )
        try:
            res = router.invoke(task, max_tier=max_tier)
        except (PolicySkip, EgressDenied, AuditBlocked, BudgetExceeded, ModelGatewayError):
            return None

        parsed, diag = parse_json_with_diagnostic(res.text, required_keys=("verdict", "confidence", "reason"))
        if not diag.ok or parsed is None:
            return None
        verdict = str(parsed.get("verdict") or "").strip().lower()
        try:
            conf = float(parsed.get("confidence", 0.0))
        except (TypeError, ValueError):
            return None
        if verdict != "corroborated" or conf < self.CORROBORATION_THRESHOLD:
            return None

        reason = str(parsed.get("reason") or "").strip()
        if rehydrator is not None and reason:
            re_res = rehydrator.text(reason)
            if re_res.unresolved_tokens:
                return None
            reason = re_res.text

        return finding.model_copy(
            update={
                "status": "corroborated",
                "sources": list(dict.fromkeys([*finding.sources, res.endpoint_id])),
                "evidence": [
                    *finding.evidence,
                    Evidence(
                        kind="model_opinion",
                        detail=reason or f"corroborated (confidence={conf:.2f})",
                        endpoint_id=res.endpoint_id,
                    ),
                ],
            }
        )

    def evaluate(
        self,
        candidates: list[Finding],
        *,
        exec_dir: Path,
        router: TieredRouter | None = None,
        min_tier: Tier = Tier.T0_LOCAL,
        max_tier: Tier = Tier.T0_LOCAL,
        source_families: dict[str, str] | None = None,
        rehydrator: Rehydrator | None = None,
    ) -> tuple[list[Finding], GateSummary]:
        """Filter candidates by location, corroboration/proof, and deduplication."""
        fam_map: dict[str, str] = dict(source_families or {})
        accepted_raw: list[Finding] = []
        dropped_bad_location = 0
        dropped_uncorroborated = 0

        for cand in candidates:
            if not verify_location(cand, exec_dir):
                dropped_bad_location += 1
                continue
            if cand.status in ("proven", "corroborated"):
                accepted_raw.append(cand)
                continue

            if router is None:
                dropped_uncorroborated += 1
                continue

            excluded = sorted({fam_map[s] for s in cand.sources if s in fam_map})
            if not router.candidates("judge", min_tier=min_tier, max_tier=max_tier, exclude_families=excluded):
                dropped_uncorroborated += 1
                continue

            promoted = self._judge_unconfirmed(
                cand,
                exec_dir=exec_dir,
                router=router,
                min_tier=min_tier,
                max_tier=max_tier,
                exclude_families=excluded,
                rehydrator=rehydrator,
            )
            if promoted is None:
                dropped_uncorroborated += 1
                continue
            accepted_raw.append(promoted)

        deduped_list, deduped_count = _dedupe_findings(accepted_raw)
        summary = GateSummary(
            accepted=len(deduped_list),
            proven=sum(1 for f in deduped_list if f.status == "proven"),
            corroborated=sum(1 for f in deduped_list if f.status == "corroborated"),
            dropped_bad_location=dropped_bad_location,
            dropped_uncorroborated=dropped_uncorroborated,
            deduped=deduped_count,
        )
        return deduped_list, summary
