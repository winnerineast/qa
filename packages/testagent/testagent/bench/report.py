"""Report rendering (DESIGN.md section 51, F1-F3).

A report is a view over a result document containing aggregate scores,
sanitized ``case_rows`` (identifiers, group buckets, correctness booleans,
numeric sub-metrics, and whitelisted telemetry), and gate outcomes. It never
contains queries, gold labels, answers, or adapter raw output.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from testagent.bench.runner import RunResult

FORMAT_VERSION = 1

FINDING_TEXT: dict[str, str] = {
    "held_out_gap": "Dev score exceeds held-out score by more than the tolerated gap; the arm may be tuned to dev.",
    "gold_sensitivity": "Rankings change when gold labels are scrambled; the arm may read the answer key.",
}


def result_document(result: RunResult, spec_hash: str) -> dict[str, Any]:
    """Build the JSON-serializable, leak-free result document for one run."""
    return {
        "format_version": FORMAT_VERSION,
        "spec_hash": spec_hash,
        "status": result.status,
        "gate_failures": list(result.gate_failures),
        "finding_codes": list(result.finding_codes),
        "scores_reported": result.scores_reported,
        "body_sha256": hashlib.sha256(result.body_json.encode("utf-8")).hexdigest(),
        "stats_config": {
            "seed": result.seed,
            "bootstrap_resamples": result.bootstrap_resamples,
        },
        "report": result.report,
        "case_rows": [dict(row) for row in result.case_rows],
    }


def render_json(document: dict[str, Any]) -> str:
    """Serialize a result document or diff payload to formatted JSON."""
    return json.dumps(document, sort_keys=True, indent=2) + "\n"


def _pct(value: float) -> str:
    return f"{value * 100:.1f}%"


def _fmt_opt(value: Any, *, pct: bool = False, digits: int = 1) -> str:
    if value is None:
        return "not reported"
    if pct:
        return _pct(float(value))
    return f"{float(value):.{digits}f}"


def _gates_table(gates: dict[str, Any]) -> list[str]:
    lines = ["| Gate | Result | Detail |", "|---|---|---|"]
    for name in sorted(gates):
        gate = gates[name]
        verdict = "pass" if gate["passed"] else "FAIL"
        lines.append(f"| {name} | {verdict} | {gate['detail']} |")
    return lines


def _metrics_table(metrics: dict[str, dict[str, dict[str, Any]]]) -> list[str]:
    lines = [
        "| Dataset | Arm | Correct | Score | 95% CI | Low N | Latency p50 / p95 (ms) | Prompt tokens |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for dataset in sorted(metrics):
        for arm in sorted(metrics[dataset]):
            m = metrics[dataset][arm]
            tokens = "not reported" if m["prompt_tokens"] is None else f"{float(m['prompt_tokens']):.1f}"
            p95 = m.get("latency_p95_ms", m["latency_p50_ms"])
            lines.append(
                f"| {dataset} | {arm} | {m['correct']}/{m['total']} | {_pct(m['score'])} "
                f"| [{_pct(m['ci_low'])}, {_pct(m['ci_high'])}] | {'yes' if m['low_n'] else 'no'} "
                f"| {m['latency_p50_ms']:.1f} / {p95:.1f} ({m['latency_method']}) | {tokens} |"
            )
    return lines


def _telemetry_table(metrics: dict[str, dict[str, dict[str, Any]]]) -> list[str]:
    lines = [
        "| Dataset | Arm | Latency p50 (ms) | Latency p95 (ms) | Prompt tok | Completion tok | Tool rounds | Recovery rate | Cache hit |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for dataset in sorted(metrics):
        for arm in sorted(metrics[dataset]):
            m = metrics[dataset][arm]
            lines.append(
                f"| {dataset} | {arm} "
                f"| {m['latency_p50_ms']:.1f} "
                f"| {float(m.get('latency_p95_ms', m['latency_p50_ms'])):.1f} "
                f"| {_fmt_opt(m.get('prompt_tokens'))} "
                f"| {_fmt_opt(m.get('completion_tokens'))} "
                f"| {_fmt_opt(m.get('avg_tool_rounds'), digits=2)} "
                f"| {_fmt_opt(m.get('tool_recovery_rate'), pct=True)} "
                f"| {_fmt_opt(m.get('cache_hit_rate'), pct=True)} |"
            )
    return lines


def _group_table(metrics: dict[str, dict[str, dict[str, Any]]]) -> list[str]:
    rows: list[str] = []
    for dataset in sorted(metrics):
        for arm in sorted(metrics[dataset]):
            by_group = metrics[dataset][arm].get("by_group") or {}
            for group in sorted(by_group):
                g = by_group[group]
                sub_s = ", ".join(f"{k}={v:.3f}" for k, v in sorted((g.get("sub_metrics") or {}).items())) or "-"
                rows.append(
                    f"| {dataset} | {arm} | {group} | {g['correct']}/{g['total']} | {_pct(g['score'])} "
                    f"| [{_pct(g['ci_low'])}, {_pct(g['ci_high'])}] | {sub_s} |"
                )
    if not rows:
        return []
    return [
        "## Group Breakdown",
        "",
        "| Dataset | Arm | Group | Correct | Score | 95% CI | Sub-metrics |",
        "|---|---|---|---|---|---|---|",
        *rows,
        "",
    ]


def render_markdown(document: dict[str, Any]) -> str:
    """Render a result document as Markdown. Every number comes from the document."""
    report = document["report"]
    sections = report["sections"]
    lines: list[str] = [
        "# Benchmark report",
        "",
        f"- Status: **{document['status']}**",
        f"- Spec hash: `{document['spec_hash']}`",
        f"- Result body SHA-256: `{document['body_sha256']}`",
    ]
    if report.get("gold_sensitivity_status") == "skipped_by_spec":
        lines.append("- Gold sensitivity: **skipped** (`gold_sensitivity_mode = off`)")
    lines.extend(["", "## Gates", ""])
    lines += _gates_table(sections.get("gates", {}))
    lines.append("")

    if document["gate_failures"]:
        lines += [
            "## Scores",
            "",
            "Not reported: a gate failed, so no numbers are shown.",
            "",
        ]
        return "\n".join(lines) + "\n"

    lines += ["## Metrics", "", *_metrics_table(report["metrics"]), ""]
    lines += ["## Telemetry", "", *_telemetry_table(report["metrics"]), ""]
    lines += _group_table(report["metrics"])

    lines += ["## Findings", ""]
    if document["finding_codes"]:
        for code in document["finding_codes"]:
            lines.append(f"- **{code}**: {FINDING_TEXT.get(code, 'See the result document.')}")
    else:
        lines.append("No findings.")
    lines.append("")
    return "\n".join(lines) + "\n"
