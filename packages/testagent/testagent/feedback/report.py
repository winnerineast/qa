"""Markdown and JSON run report generator."""

from __future__ import annotations

from dataclasses import asdict
import json
from pathlib import Path
from typing import Any

from testagent.arch import (
    load_arch_map,
    load_latest_refactor_plan,
    render_arch_map_mermaid,
    render_fr_matrix_markdown,
)
from testagent.contracts import Finding, RunRecord
from testagent.feedback.html_report import write_html_report
from testagent.probes.base import ProbeOutcome
from testagent.store.db import FindingsStore
from testagent.ui.feature_map import compute_coverage, load_feature_map, render_feature_map_mermaid

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_MAX_MD_ROWS = 100


def _sorted_findings(outcomes: list[ProbeOutcome]) -> list[Finding]:
    items = [f for out in outcomes for f in out.findings]
    items.sort(
        key=lambda f: (
            _SEV_ORDER.get(f.severity, 9),
            f.probe,
            f.path or "",
            f.line_start or 0,
            f.fingerprint,
        )
    )
    return items


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def write_report(
    run_dir: Path,
    run: RunRecord,
    outcomes: list[ProbeOutcome],
    store: FindingsStore,
    *,
    duration_s: float = 0.0,
) -> tuple[Path, Path]:
    """Write `report.md` and `report.json` under `run_dir`."""
    run_dir.mkdir(parents=True, exist_ok=True)
    findings = _sorted_findings(outcomes)
    egress_rows = store.list_egress_for_run(run.run_id)

    fmap = (
        load_feature_map(run.target)
        if any(o.probe in {"ui_smoke", "ui_user_sim"} for o in outcomes)
        else None
    )
    ui_cov = compute_coverage(fmap) if (fmap is not None and fmap.states) else None
    ran_arch = any(o.probe in {"arch_audit", "arch_advisor"} for o in outcomes)
    arch_map = load_arch_map(run.target) if ran_arch else None
    arch_plan = load_latest_refactor_plan(run.target) if ran_arch else []

    payload: dict[str, Any] = {
        "run": run.model_dump(),
        "duration_s": round(duration_s, 3),
        "outcomes": [out.model_dump() for out in outcomes],
        "findings_count": len(findings),
        "egress_ledger": egress_rows,
    }
    if ui_cov is not None:
        payload["ui_feature_map_coverage"] = asdict(ui_cov)
    if arch_map is not None:
        payload["arch_metrics"] = arch_map.metrics.model_dump()
        payload["arch_cycles"] = arch_map.cycles
        payload["arch_refactor_tasks"] = len(arch_plan)
        if arch_map.fr_matrix is not None:
            payload["fr_matrix"] = arch_map.fr_matrix.model_dump()
    json_path = run_dir / "report.json"
    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    lines: list[str] = [
        f"# TestAgent Run Report: `{run.target}`",
        "",
        "## Run Metadata",
        f"- **Run ID**: `{run.run_id}`",
        f"- **Target SHA**: `{run.target_sha}`",
        f"- **Matrix Hash**: `{run.matrix_hash}`",
        f"- **Status**: `{run.status}`",
        f"- **Duration**: `{duration_s:.2f}s`",
        "",
        "## Probe Summary",
        "| Probe | Status | Findings | Summary |",
        "|---|---|---:|---|",
    ]
    for out in outcomes:
        summary_str = _md_escape(json.dumps(out.summary, sort_keys=True))
        lines.append(f"| `{out.probe}` | `{out.status}` | {len(out.findings)} | `{summary_str}` |")

    # Baseline delta section if test_suite ran.
    suite_out = next((o for o in outcomes if o.probe == "test_suite" and o.status == "ok"), None)
    if suite_out is not None:
        lines.extend(["", "## Baseline Delta"])
        passed = suite_out.summary.get("passed", 0)
        failed = suite_out.summary.get("failed", 0)
        prev = suite_out.summary.get("prev_baseline")
        if prev is None:
            lines.append(f"- Initial baseline recorded: `{passed} passed`, `{failed} failed`.")
        else:
            prev_sha, prev_pass, prev_fail = prev
            dp = int(passed) - int(prev_pass)
            df = int(failed) - int(prev_fail)
            lines.append(
                f"- Previous `{str(prev_sha)[:12]}`: `{prev_pass} passed, {prev_fail} failed` -> "
                f"Current: `{passed} passed ({dp:+d}), {failed} failed ({df:+d})`."
            )

    # Claim verification breakdown if claim_verifier ran.
    claim_out = next((o for o in outcomes if o.probe == "claim_verifier" and o.summary.get("claims")), None)
    if claim_out is not None:
        lines.extend(
            [
                "",
                "## Claim Verification Summary",
                "| Claim | Verdict | C1 Git | C2 Scope | C3 Tests | C4 Revert | Notes |",
                "|---|---|---|---|---|---|---|",
            ]
        )
        for row in claim_out.summary["claims"]:
            notes_str = _md_escape("; ".join(row.get("notes") or [])) or "-"
            lines.append(
                f"| `{row['claim_id']}` | `{row['verdict']}` | `{row['c1_git']}` | "
                f"`{row['c2_scope']}` | `{row['c3_tests']}` | `{row['c4_revert']}` | {notes_str} |"
            )

    lines.extend(["", f"## Findings ({len(findings)} total)"])
    if not findings:
        lines.append("No findings.")
    else:
        lines.extend(
            [
                "| Severity | Category | Status | Location | Rule | Title |",
                "|---|---|---|---|---|---|",
            ]
        )
        for f in findings[:_MAX_MD_ROWS]:
            loc = f"{f.path}:{f.line_start}" if (f.path and f.line_start) else (f.path or "-")
            lines.append(
                f"| `{f.severity}` | `{f.category}` | `{f.status}` | `{_md_escape(loc)}` | "
                f"`{f.rule_id or '-'}` | {_md_escape(f.title)} |"
            )
        if len(findings) > _MAX_MD_ROWS:
            lines.append(f"\n*... and {len(findings) - _MAX_MD_ROWS} more finding(s) in `report.json`.*")

    lines.extend(["", "## Egress Ledger"])
    if not egress_rows:
        lines.append("No model egress.")
    else:
        lines.extend(
            [
                "| Endpoint | Tier | Files Sent | Files Denied | Audit Result |",
                "|---|---|---:|---:|---|",
            ]
        )
        for row in egress_rows:
            lines.append(
                f"| `{row['endpoint_id']}` | `T{row['tier']}` | {row['files_sent']} | "
                f"{row['files_denied']} | `{row['audit_result']}` |"
            )

    if fmap is not None and ui_cov is not None:
        lines.extend(
            [
                "",
                "## UI Feature Map & Coverage",
                f"- **States**: `{ui_cov.total_states}` (`state_coverage={ui_cov.state_coverage:.1%}`)",
                (
                    f"- **Transitions**: `{ui_cov.total_edges}` "
                    f"(`verified={ui_cov.verified_edges}`, `failed={ui_cov.failed_edges}`, "
                    f"`regressed={ui_cov.regressed_edges}`, `untested={ui_cov.untested_edges}`, "
                    f"`edge_coverage={ui_cov.edge_coverage:.1%}`)"
                ),
                "",
                "```mermaid",
                render_feature_map_mermaid(fmap),
                "```",
            ]
        )

    visual_diffs = [
        item
        for out in outcomes
        for item in (out.summary.get("visual_diff_artifacts") or [])
        if isinstance(item, dict)
    ]
    if visual_diffs:
        lines.extend(
            [
                "",
                "## Visual Regression Diffs",
                "| Route | Viewport | Diff Ratio | Baseline | Current | Diff PNG |",
                "|---|---|---:|---|---|---|",
            ]
        )
        for item in visual_diffs:
            lines.append(
                f"| `{_md_escape(str(item.get('route', '-')))}` | `{_md_escape(str(item.get('viewport', '-')))}` | "
                f"{float(item.get('diff_ratio', 0.0)):.1%} | `{_md_escape(str(item.get('baseline', '-')))}` | "
                f"`{_md_escape(str(item.get('current', '-')))}` | `{_md_escape(str(item.get('diff', '-')))}` |"
            )

    if arch_map is not None:
        am = arch_map.metrics
        lines.extend(
            [
                "",
                "## Architecture Map & Entropy Scorecard",
                f"- **Modules**: `{am.total_modules}` | **Internal Edges**: `{am.total_internal_edges}` | **Entropy Score**: `{am.entropy_score}`",
                (
                    f"- **Breakdown**: `cycles={am.cycle_count}`, `layer_violations={am.layer_violations}`, "
                    f"`duplicates={am.duplicate_clusters}`, `temporal_couplings={am.temporal_couplings}`, "
                    f"`ssot_drifts={am.ssot_drifts}`, `god={am.god_modules}`, "
                    f"`dead={am.dead_modules}`, `shallow={am.shallow_modules}`"
                ),
                "",
                "```mermaid",
                render_arch_map_mermaid(arch_map),
                "```",
            ]
        )
        if arch_map.fr_matrix is not None:
            lines.extend(
                [
                    "",
                    "### FR-DP Design Matrix (Axiomatic Independence)",
                    render_fr_matrix_markdown(arch_map.fr_matrix),
                ]
            )
        if arch_plan:
            lines.extend(
                [
                    "",
                    "### Prioritized Refactor Task Pool",
                    "| Priority | Rule | Targets | Callers | Baseline Tests | Recommendation |",
                    "|---|---|---|---|---|---|",
                ]
            )
            for t in arch_plan[:30]:
                lines.append(
                    f"| `{t.priority}` | `{_md_escape(t.rule_id)}` | `{_md_escape(', '.join(t.target_modules) or '-')}` | "
                    f"`{_md_escape(', '.join(t.callers) or 'none')}` | `{_md_escape(', '.join(t.baseline_tests) or 'none')}` | "
                    f"{_md_escape(t.recommended_option[:140])} |"
                )

    md_path = run_dir / "report.md"
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    write_html_report(
        run_dir,
        run,
        outcomes,
        store,
        duration_s=duration_s,
        fmap=fmap,
        ui_cov=ui_cov,
        arch_map=arch_map,
        arch_plan=arch_plan,
    )
    return md_path, json_path
