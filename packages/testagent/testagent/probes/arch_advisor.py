"""Privacy-guarded LLM architecture advisor (`arch_advisor`) running Deletion Tests & semantic deduplication."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from testagent.arch.analyzer import build_arch_map, load_arch_map, save_arch_map
from testagent.arch.rules import load_effective_arch_config
from testagent.arch.verifier import build_deterministic_refactor_tasks, save_refactor_plan
from testagent.contracts import (
    AuditBlocked,
    BudgetExceeded,
    EgressDenied,
    Evidence,
    Finding,
    ModelGatewayError,
    ModelTask,
    PolicySkip,
    Severity,
)
from testagent.jsonparse import parse_json_with_diagnostic
from testagent.probes.base import ProbeContext, ProbeOutcome, make_fingerprint


def _valid_sev(val: Any) -> Severity:
    s = str(val or "").strip().lower()
    if s in {"critical", "high", "medium", "low", "info"}:
        return s  # type: ignore[return-value]
    return "medium"


class ArchAdvisorProbe:
    """Evaluates semantic duplication and Ousterhout Deletion Tests via EgressGuard + TieredRouter."""

    name = "arch_advisor"

    def run(self, ctx: ProbeContext) -> ProbeOutcome:
        if ctx.router is None:
            return ProbeOutcome(
                probe=self.name,
                status="skipped_by_policy",
                findings=[],
                summary={"reason": "no_router"},
            )

        cfg, _ = load_effective_arch_config(ctx.profile, ctx.exec_dir)
        if not cfg.enabled:
            return ProbeOutcome(
                probe=self.name,
                status="skipped_by_policy",
                findings=[],
                summary={"reason": "arch_disabled"},
            )

        arch_map = load_arch_map(ctx.profile.name)
        if arch_map is None or (arch_map.target_sha and arch_map.target_sha != ctx.target_sha):
            repo_path = Path(ctx.profile.repo)
            arch_map, _meta = build_arch_map(
                ctx.exec_dir,
                target=ctx.profile.name,
                target_sha=ctx.target_sha,
                config=cfg,
                git_source_dir=repo_path if repo_path.is_dir() else ctx.exec_dir,
                extra_exclude_globs=list(ctx.profile.files.ignore_review),
            )
            save_arch_map(arch_map)

        det_tasks = build_deterministic_refactor_tasks(arch_map, ctx.candidate_findings, ctx.exec_dir)

        if not arch_map.modules:
            save_refactor_plan(ctx.profile.name, ctx.run_id, det_tasks)
            return ProbeOutcome(
                probe=self.name,
                status="ok",
                findings=[],
                summary={"modules_evaluated": 0, "tasks": len(det_tasks)},
            )

        # Pick compact structural digest + up to max_files hotspot files
        hotspot_nodes = sorted(
            arch_map.modules,
            key=lambda n: (
                -(1 if n.is_shallow_wrapper else 0),
                -(n.fan_in + n.fan_out),
                -n.loc,
                n.id,
            ),
        )[: min(4, max(1, ctx.max_files))]
        hotspot_ids = [n.id for n in hotspot_nodes if (ctx.exec_dir / n.id).is_file()]
        summary_lines = [
            f"- {n.id}: loc={n.loc}, fan_in={n.fan_in}, fan_out={n.fan_out}, shallow={n.is_shallow_wrapper}, exports={','.join(n.exported_symbols[:6])}"
            for n in arch_map.modules[:25]
        ]

        prompt = (
            "Analyze the attached repository modules and structural graph for:\n"
            "1) Canonical Implementation drift (two modules solving the same semantic responsibility that should merge).\n"
            "2) Ousterhout Deletion Test candidates (shallow pass-through wrappers whose removal reduces total complexity).\n"
            f"Cycles detected: {arch_map.cycles}\n"
            "Module overview:\n"
            + "\n".join(summary_lines)
            + "\n\n"
            'Respond strictly with JSON: {"advice": [{"rule_id": "arch_semantic_duplicate"|"arch_deletion_candidate", '
            '"severity": "high"|"medium"|"low", "modules": ["path/a.py"], "title": "short summary", '
            '"rationale": "complexity/deletion test analysis", "recommended_option": "concrete action", '
            '"needs_human_decision": false}]}'
        )

        task = ModelTask(
            role="review",
            system="You are a software architect applying Ousterhout Deep Modules and Deletion Tests. Output strict JSON only.",
            prompt=prompt,
            payload_files=hotspot_ids,
            json_schema={"type": "object"},
            min_tier=ctx.min_tier,
            max_file_chars=4500,
        )

        try:
            res = ctx.router.invoke(task, max_tier=ctx.max_tier)
        except (PolicySkip, EgressDenied, AuditBlocked, BudgetExceeded, ModelGatewayError) as exc:
            save_refactor_plan(ctx.profile.name, ctx.run_id, det_tasks)
            return ProbeOutcome(
                probe=self.name,
                status="skipped_by_policy",
                findings=[],
                summary={"reason": type(exc).__name__, "tasks": len(det_tasks)},
            )

        parsed, diag = parse_json_with_diagnostic(res.text, required_keys=("advice",))
        if not diag.ok or parsed is None or not isinstance(parsed.get("advice"), list):
            save_refactor_plan(ctx.profile.name, ctx.run_id, det_tasks)
            return ProbeOutcome(
                probe=self.name,
                status="ok",
                findings=[],
                summary={
                    "modules_evaluated": len(hotspot_ids),
                    "json_failure": diag.failure_kind or "invalid_advice",
                    "tasks": len(det_tasks),
                },
            )

        known_ids = {m.id for m in arch_map.modules}
        findings: list[Finding] = []
        enriched_tasks = list(det_tasks)

        for idx, raw_item in enumerate(parsed["advice"], start=1):
            if not isinstance(raw_item, dict):
                continue
            item = dict(raw_item)
            if ctx.rehydrator is not None:
                for k in ("title", "rationale", "recommended_option"):
                    if isinstance(item.get(k), str) and item[k]:
                        item[k] = ctx.rehydrator.text(item[k]).text

            raw_mods = [str(m).replace("\\", "/") for m in (item.get("modules") or []) if m]
            anchored = [m for m in raw_mods if m in known_ids]
            primary = anchored[0] if anchored else (raw_mods[0] if raw_mods else None)
            rule_id = str(item.get("rule_id") or "arch_deletion_candidate")
            if rule_id not in {"arch_semantic_duplicate", "arch_deletion_candidate"}:
                rule_id = "arch_deletion_candidate"
            title = str(item.get("title") or f"Architecture simplification opportunity ({rule_id})").strip()
            rationale = str(item.get("rationale") or item.get("recommended_option") or title).strip()
            rec_opt = str(item.get("recommended_option") or rationale).strip()

            # Corroborate only when anchored to real known ArchMap modules; otherwise keep unconfirmed
            status = "corroborated" if anchored else "unconfirmed"
            sev = _valid_sev(item.get("severity"))
            fp = make_fingerprint(self.name, rule_id, primary, f"advisor:{','.join(raw_mods)}")
            findings.append(
                Finding(
                    fingerprint=fp,
                    probe=self.name,
                    category="architecture",
                    severity=sev,
                    title=title,
                    path=primary,
                    line_start=1 if primary else None,
                    line_end=1 if primary else None,
                    symbol=f"advisor:{','.join(anchored or raw_mods)}",
                    rule_id=rule_id,
                    evidence=[Evidence(kind="model_opinion", detail=rationale, endpoint_id=res.endpoint_id)],
                    repro=None,
                    status=status,  # type: ignore[arg-type]
                    sources=[self.name, res.endpoint_id],
                    target_sha=ctx.target_sha,
                )
            )
            if anchored:
                extra_tasks = build_deterministic_refactor_tasks(arch_map, [findings[-1]], ctx.exec_dir)
                for et in extra_tasks:
                    et.recommended_option = rec_opt
                    et.needs_human_decision = bool(item.get("needs_human_decision"))
                    if et.task_id not in {t.task_id for t in enriched_tasks}:
                        enriched_tasks.append(et)

        latest_p, _run_p = save_refactor_plan(ctx.profile.name, ctx.run_id, enriched_tasks)
        return ProbeOutcome(
            probe=self.name,
            status="ok",
            findings=findings,
            summary={
                "modules_evaluated": len(hotspot_ids),
                "advice_count": len(findings),
                "tasks": len(enriched_tasks),
                "plan_path": str(latest_p),
            },
        )
