"""Read-only agentic exploration probe running inside `.git`-less ModelWorkspace."""

from __future__ import annotations

from testagent.contracts import (
    AuditBlocked,
    BudgetExceeded,
    EgressDenied,
    Evidence,
    Finding,
    ModelGatewayError,
    ModelTask,
    PolicySkip,
)
from testagent.evidence import EvidenceGate
from testagent.jsonparse import parse_json_with_diagnostic
from testagent.privacy.classify import normalize_relpath
from testagent.probes.base import ProbeContext, ProbeOutcome, make_fingerprint
from testagent.probes.llm_review import _coerce_category, _coerce_severity, _collect_diff_candidates
from testagent.sandbox import ModelWorkspace


class AgentExplorerProbe:
    """Runs an `explore` CLI agent inside an isolated, audited, `.git`-less ModelWorkspace."""

    name = "agent_explorer"

    def run(self, ctx: ProbeContext) -> ProbeOutcome:
        if ctx.router is None:
            return ProbeOutcome(
                probe=self.name,
                status="skipped_by_policy",
                findings=[],
                summary={"reason": "no_explore_endpoint_within_tier"},
            )
        cands = ctx.router.candidates("explore", min_tier=ctx.min_tier, max_tier=ctx.max_tier)
        if not cands:
            return ProbeOutcome(
                probe=self.name,
                status="skipped_by_policy",
                findings=[],
                summary={"reason": "no_explore_endpoint_within_tier"},
            )

        ranked, effective_range = _collect_diff_candidates(ctx)
        selected = [p for p, _ in ranked[: ctx.max_files]]
        if not selected:
            return ProbeOutcome(probe=self.name, status="ok", findings=[], summary={"files_staged": 0})

        ep = cands[0]
        guard = getattr(ctx.router, "_guard", None)
        pipeline = getattr(guard, "pipeline", None)
        auditor = getattr(guard, "auditor", None)
        if pipeline is None or auditor is None:
            return ProbeOutcome(
                probe=self.name,
                status="skipped_by_policy",
                findings=[],
                summary={"reason": "missing_egress_guard_for_workspace"},
            )

        raw_files = {
            rel: (ctx.exec_dir / rel).read_text(encoding="utf-8", errors="replace")
            for rel in selected
            if (ctx.exec_dir / rel).is_file()
        }
        ws = ModelWorkspace(
            files=raw_files,
            pipeline=pipeline,
            auditor=auditor,
            tier=ep.tier,
            endpoint_id=ep.id,
        )

        raw_hypotheses: list[Finding] = []
        driver = ctx.router._drivers.get(ep.driver)
        prev_ws_dir = getattr(driver, "workspace_dir", None)
        try:
            with ws as ws_dir:
                if driver is not None and hasattr(driver, "workspace_dir"):
                    driver.workspace_dir = ws_dir
                try:
                    file_list = "\n".join(f"- {red}" for red in sorted(ws.redacted_paths.values()))
                    prompt = (
                        "Inspect the codebase files in your workspace for architectural boundary violations, "
                        "cross-module regressions, or unhandled exceptions.\n"
                        f"Staged files:\n{file_list}\n\n"
                        'Respond strictly with JSON: {"findings": [{"path": "...", "line_start": 1, '
                        '"category": "bug"|"security"|"rule_violation", "severity": "high"|"medium"|"low", '
                        '"symbol": "...", "title": "...", "explanation": "..."}]}'
                    )
                    res = ctx.router.invoke(
                        ModelTask(
                            role="explore",
                            system="Return valid JSON only.",
                            prompt=prompt,
                            json_schema={"type": "object"},
                            min_tier=ctx.min_tier,
                        ),
                        endpoint_id=ep.id,
                        max_tier=ctx.max_tier,
                    )
                finally:
                    if driver is not None and hasattr(driver, "workspace_dir"):
                        driver.workspace_dir = prev_ws_dir
        except (PolicySkip, EgressDenied, AuditBlocked, BudgetExceeded, ModelGatewayError) as exc:
            return ProbeOutcome(
                probe=self.name,
                status="error",
                findings=[],
                summary={"reason": type(exc).__name__, "files_staged": ws.files_sent},
            )

        json_diagnostics: list[dict[str, object]] = []
        parsed, diag = parse_json_with_diagnostic(res.text, required_keys=("findings",))
        if not diag.ok:
            json_diagnostics.append(
                {
                    "endpoint_id": res.endpoint_id,
                    "failure_kind": diag.failure_kind,
                    "char_count": diag.char_count,
                    "had_code_fence": diag.had_code_fence,
                    "missing_keys": list(diag.missing_keys),
                }
            )
        if diag.ok and parsed and isinstance(parsed.get("findings"), list):
            for item in parsed["findings"]:
                if not isinstance(item, dict):
                    continue
                item_d = dict(item)
                if ctx.rehydrator is not None:
                    item_d, unres = ctx.rehydrator.finding(item_d)
                    if unres:
                        continue
                rel = normalize_relpath(str(item_d.get("path") or ""))
                if not rel:
                    continue
                ls_val = int(item_d.get("line_start") or 1)
                cat = _coerce_category(item_d.get("category"))
                sev = _coerce_severity(item_d.get("severity"))
                title = str(item_d.get("title") or "Explorer finding").strip()[:160]
                detail = str(item_d.get("explanation") or title).strip()[:1000]
                sym = str(item_d.get("symbol") or "").strip() or None
                cand = Finding(
                    fingerprint=make_fingerprint(self.name, cat, rel, f"{sym or ''}:L{ls_val}"),
                    probe=self.name,
                    category=cat,
                    severity=sev,
                    title=title,
                    path=rel,
                    line_start=ls_val,
                    line_end=ls_val,
                    symbol=sym,
                    rule_id=cat,
                    evidence=[Evidence(kind="model_opinion", detail=detail, endpoint_id=res.endpoint_id)],
                    status="unconfirmed",
                    sources=[self.name, res.endpoint_id],
                    target_sha=ctx.target_sha,
                )
                raw_hypotheses.append(cand)
                ctx.candidate_findings.append(cand)

        source_families = {
            ep_id: e.family for ep_id, e in getattr(ctx.router, "_endpoints", {}).items()
        }
        accepted, gate_sum = EvidenceGate().evaluate(
            raw_hypotheses,
            exec_dir=ctx.exec_dir,
            router=ctx.router,
            min_tier=ctx.min_tier,
            max_tier=ctx.max_tier,
            source_families=source_families,
            rehydrator=ctx.rehydrator,
        )
        return ProbeOutcome(
            probe=self.name,
            status="ok",
            findings=accepted,
            summary={
                "diff_range": effective_range,
                "files_staged": ws.files_sent,
                "files_denied": ws.files_denied,
                "raw_hypotheses": len(raw_hypotheses),
                "json_diagnostics": json_diagnostics,
                "gate": gate_sum.model_dump(),
            },
        )
