"""Zero-dependency, XSS-safe interactive single-file HTML run report generator."""

from __future__ import annotations

import base64
import html
import json
from pathlib import Path
from typing import Sequence

from testagent.arch import render_arch_map_mermaid, render_fr_matrix_html
from testagent.contracts import ArchMap, FeatureMap, Finding, RefactorTask, RunRecord
from testagent.probes.base import ProbeOutcome
from testagent.store.db import FindingsStore
from testagent.ui.feature_map import FeatureMapCoverage, render_feature_map_mermaid

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_MAX_HTML_ROWS = 200


def _esc(val: object) -> str:
    return html.escape(str(val), quote=True)


def _png_data_uri(raw_path: object) -> str | None:
    txt = str(raw_path or "").strip()
    if not txt:
        return None
    p = Path(txt)
    if not p.is_file():
        return None
    try:
        b64 = base64.b64encode(p.read_bytes()).decode("ascii")
        return f"data:image/png;base64,{b64}"
    except Exception:
        return None


def render_html_report(
    run: RunRecord,
    outcomes: Sequence[ProbeOutcome],
    store: FindingsStore,
    *,
    duration_s: float = 0.0,
    fmap: FeatureMap | None = None,
    ui_cov: FeatureMapCoverage | None = None,
    arch_map: ArchMap | None = None,
    arch_plan: Sequence[RefactorTask] | None = None,
) -> str:
    """Render a self-contained interactive HTML report with zero external CDN dependencies."""
    findings: list[Finding] = [f for out in outcomes for f in out.findings]
    findings.sort(
        key=lambda f: (
            _SEV_ORDER.get(f.severity, 9),
            f.probe,
            f.path or "",
            f.line_start or 0,
            f.fingerprint,
        )
    )
    egress_rows = store.list_egress_for_run(run.run_id)
    visual_diffs = [
        item
        for out in outcomes
        for item in (out.summary.get("visual_diff_artifacts") or [])
        if isinstance(item, dict)
    ]

    probe_rows_html: list[str] = []
    for out in outcomes:
        probe_rows_html.append(
            "<tr>"
            f"<td><code>{_esc(out.probe)}</code></td>"
            f"<td><span class='badge badge-{_esc(out.status)}'>{_esc(out.status)}</span></td>"
            f"<td>{len(out.findings)}</td>"
            f"<td><code>{_esc(json.dumps(out.summary, sort_keys=True))}</code></td>"
            "</tr>"
        )

    finding_rows_html: list[str] = []
    for f in findings[:_MAX_HTML_ROWS]:
        loc = f"{f.path}:{f.line_start}" if (f.path and f.line_start) else (f.path or "-")
        ev_detail = f.evidence[0].detail if f.evidence else ""
        row_info = store.get_finding_row(f.fingerprint)
        lifecycle = str(row_info.get("lifecycle") or "new") if row_info else "new"
        finding_rows_html.append(
            f"<tr class='finding-row' data-severity='{_esc(f.severity)}' data-status='{_esc(f.status)}'>"
            f"<td><span class='badge sev-{_esc(f.severity)}'>{_esc(f.severity)}</span></td>"
            f"<td><code>{_esc(f.category)}</code></td>"
            f"<td><code>{_esc(f.status)}</code> / <code>{_esc(lifecycle)}</code></td>"
            f"<td><code>{_esc(loc)}</code></td>"
            f"<td><code>{_esc(f.rule_id or '-')}</code></td>"
            f"<td><strong>{_esc(f.title)}</strong>"
            + (f"<div class='detail'>{_esc(ev_detail[:400])}</div>" if ev_detail else "")
            + "</td>"
            "</tr>"
        )

    vis_cards_html: list[str] = []
    for item in visual_diffs:
        base_uri = _png_data_uri(item.get("baseline"))
        cur_uri = _png_data_uri(item.get("current"))
        diff_uri = _png_data_uri(item.get("diff"))
        ratio_pct = f"{float(item.get('diff_ratio') or 0.0):.1%}"
        panes: list[str] = []
        for label, uri in (("Baseline", base_uri), ("Current", cur_uri), ("Diff Highlight", diff_uri)):
            if uri:
                panes.append(
                    f"<div class='diff-pane'><div class='pane-lbl'>{_esc(label)}</div>"
                    f"<img alt='{_esc(label)}' src='{uri}' /></div>"
                )
        vis_cards_html.append(
            "<div class='diff-card'>"
            f"<div class='diff-hdr'><code>{_esc(item.get('route', '-'))}</code> "
            f"[{_esc(item.get('viewport', '-'))}] &mdash; Diff: <strong>{_esc(ratio_pct)}</strong></div>"
            f"<div class='diff-grid'>{''.join(panes)}</div>"
            "</div>"
        )

    fmap_section = ""
    if fmap is not None and ui_cov is not None:
        mermaid_txt = render_feature_map_mermaid(fmap)
        fmap_section = (
            "<section class='card'>"
            "<h2>UI Feature Map &amp; Coverage</h2>"
            f"<p>States: <strong>{ui_cov.total_states}</strong> (coverage {_esc(f'{ui_cov.state_coverage:.1%}')}) | "
            f"Edges: <strong>{ui_cov.total_edges}</strong> "
            f"(verified={ui_cov.verified_edges}, failed={ui_cov.failed_edges}, "
            f"regressed={ui_cov.regressed_edges}, untested={ui_cov.untested_edges}, "
            f"coverage {_esc(f'{ui_cov.edge_coverage:.1%}')})</p>"
            f"<pre class='mermaid'>{_esc(mermaid_txt)}</pre>"
            "</section>"
        )

    arch_section = ""
    if arch_map is not None:
        am = arch_map.metrics
        arch_mermaid = render_arch_map_mermaid(arch_map)
        task_rows_html: list[str] = []
        for t in (arch_plan or ())[:40]:
            human_tag = " <span class='badge sev-high'>human decision</span>" if t.needs_human_decision else ""
            task_rows_html.append(
                "<tr>"
                f"<td><span class='badge sev-medium'>{_esc(t.priority)}</span></td>"
                f"<td><code>{_esc(t.rule_id)}</code>{human_tag}</td>"
                f"<td><code>{_esc(', '.join(t.target_modules) or '-')}</code></td>"
                f"<td><code>{_esc(', '.join(t.callers) or 'none')}</code></td>"
                f"<td><code>{_esc(', '.join(t.baseline_tests) or 'none')}</code></td>"
                f"<td>{_esc(t.recommended_option)}</td>"
                "</tr>"
            )
        tasks_table = (
            "<table><thead><tr><th>Priority</th><th>Rule</th><th>Targets</th><th>Callers</th>"
            "<th>Baseline Tests</th><th>Recommendation</th></tr></thead>"
            f"<tbody>{''.join(task_rows_html)}</tbody></table>"
            if task_rows_html
            else "<p>No refactor tasks queued.</p>"
        )
        fr_html = (
            render_fr_matrix_html(arch_map.fr_matrix)
            if arch_map.fr_matrix is not None
            else ""
        )
        arch_section = (
            "<section class='card'>"
            "<h2>Architecture Map &amp; Entropy Scorecard</h2>"
            f"<p>Modules: <strong>{am.total_modules}</strong> | Edges: <strong>{am.total_internal_edges}</strong> | "
            f"Entropy Score: <strong>{am.entropy_score}</strong> "
            f"(cycles={am.cycle_count}, layer_violations={am.layer_violations}, "
            f"duplicates={am.duplicate_clusters}, temporal_couplings={am.temporal_couplings}, "
            f"ssot_drifts={am.ssot_drifts}, god={am.god_modules}, dead={am.dead_modules}, shallow={am.shallow_modules}, "
            f"fr_status={_esc(arch_map.fr_matrix.status if arch_map.fr_matrix else 'none')}, "
            f"fr_upper={am.fr_upper_violations})</p>"
            f"<pre class='mermaid'>{_esc(arch_mermaid)}</pre>"
            f"{fr_html}"
            f"<h3>Refactor Task Pool</h3>{tasks_table}"
            "</section>"
        )

    egress_rows_html = [
        "<tr>"
        f"<td><code>{_esc(row['endpoint_id'])}</code></td>"
        f"<td><code>T{_esc(row['tier'])}</code></td>"
        f"<td>{int(row['files_sent'])}</td>"
        f"<td>{int(row['files_denied'])}</td>"
        f"<td><code>{_esc(row['audit_result'])}</code></td>"
        "</tr>"
        for row in egress_rows
    ]

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>TestAgent Report - {_esc(run.target)}</title>
<style>
  :root {{ --bg: #0f172a; --panel: #1e293b; --border: #334155; --fg: #e2e8f0; --muted: #94a3b8; }}
  body {{ margin: 0; padding: 24px; background: var(--bg); color: var(--fg); font-family: system-ui, -apple-system, sans-serif; line-height: 1.45; }}
  h1, h2 {{ margin: 0 0 12px 0; }}
  .meta {{ color: var(--muted); font-size: 13px; margin-bottom: 20px; }}
  .card {{ background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 16px; margin-bottom: 18px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ border-bottom: 1px solid var(--border); padding: 8px 10px; text-align: left; vertical-align: top; }}
  th {{ color: var(--muted); font-weight: 600; }}
  code {{ background: #0b1220; padding: 2px 5px; border-radius: 4px; font-size: 12px; word-break: break-all; }}
  .detail {{ color: var(--muted); font-size: 12px; margin-top: 4px; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; text-transform: uppercase; }}
  .sev-critical {{ background: #7f1d1d; color: #fecaca; }}
  .sev-high {{ background: #9a3412; color: #fed7aa; }}
  .sev-medium {{ background: #854d0e; color: #fef08a; }}
  .sev-low {{ background: #1e3a8a; color: #bfdbfe; }}
  .sev-info {{ background: #334155; color: #cbd5e1; }}
  .badge-ok {{ background: #14532d; color: #bbf7d0; }}
  .badge-error {{ background: #7f1d1d; color: #fecaca; }}
  .filters {{ display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 12px; }}
  .filter-btn {{ background: #0f172a; color: var(--fg); border: 1px solid var(--border); padding: 5px 12px; border-radius: 6px; cursor: pointer; font-size: 12px; }}
  .filter-btn.active {{ background: #2563eb; border-color: #3b82f6; color: #ffffff; }}
  .diff-card {{ border: 1px solid var(--border); border-radius: 6px; padding: 12px; margin-top: 10px; background: #0b1220; }}
  .diff-hdr {{ margin-bottom: 8px; font-size: 13px; }}
  .diff-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 10px; }}
  .diff-pane img {{ max-width: 100%; border: 1px solid var(--border); border-radius: 4px; background: #ffffff; }}
  .pane-lbl {{ font-size: 11px; color: var(--muted); margin-bottom: 4px; }}
  pre.mermaid {{ background: #0b1220; padding: 12px; border-radius: 6px; overflow-x: auto; font-size: 12px; }}
  .fr-section {{ margin-top: 14px; }}
  .fr-matrix {{ width: auto; border-collapse: collapse; margin-top: 8px; }}
  .fr-matrix th, .fr-matrix td {{ border: 1px solid var(--border); padding: 6px 10px; text-align: center; }}
  .fr-matrix tbody th {{ text-align: left; }}
  .fr-self {{ background: #1e3a8a; color: #dbeafe; font-weight: 700; }}
  .fr-lower {{ background: #14532d; color: #dcfce7; }}
  .fr-upper {{ background: #7f1d1d; color: #fecaca; font-weight: 700; }}
  .fr-empty {{ color: var(--muted); }}
</style>
</head>
<body>
  <h1>TestAgent Run Report: <code>{_esc(run.target)}</code></h1>
  <div class="meta">
    Run: <code>{_esc(run.run_id)}</code> |
    SHA: <code>{_esc(run.target_sha)}</code> |
    Status: <strong>{_esc(run.status)}</strong> |
    Duration: <strong>{duration_s:.2f}s</strong>
  </div>

  <section class="card">
    <h2>Probe Summary</h2>
    <table>
      <thead><tr><th>Probe</th><th>Status</th><th>Findings</th><th>Summary</th></tr></thead>
      <tbody>{''.join(probe_rows_html) or '<tr><td colspan="4">No probes ran.</td></tr>'}</tbody>
    </table>
  </section>

  <section class="card">
    <h2>Findings ({len(findings)} total)</h2>
    <div class="filters" role="group" aria-label="Severity filter">
      <button type="button" class="filter-btn active" onclick="filterFindings('all', this)">All ({len(findings)})</button>
      <button type="button" class="filter-btn" onclick="filterFindings('critical', this)">Critical</button>
      <button type="button" class="filter-btn" onclick="filterFindings('high', this)">High</button>
      <button type="button" class="filter-btn" onclick="filterFindings('medium', this)">Medium</button>
      <button type="button" class="filter-btn" onclick="filterFindings('low', this)">Low</button>
    </div>
    <table>
      <thead><tr><th>Severity</th><th>Category</th><th>Status / Lifecycle</th><th>Location</th><th>Rule</th><th>Title &amp; Evidence</th></tr></thead>
      <tbody>{''.join(finding_rows_html) or '<tr><td colspan="6">No findings.</td></tr>'}</tbody>
    </table>
  </section>

  {f"<section class='card'><h2>Visual Regression Diffs</h2>{''.join(vis_cards_html)}</section>" if vis_cards_html else ""}
  {fmap_section}
  {arch_section}

  <section class="card">
    <h2>Egress Ledger</h2>
    <table>
      <thead><tr><th>Endpoint</th><th>Tier</th><th>Files Sent</th><th>Files Denied</th><th>Audit Result</th></tr></thead>
      <tbody>{''.join(egress_rows_html) or '<tr><td colspan="5">No model egress.</td></tr>'}</tbody>
    </table>
  </section>

<script>
function filterFindings(sev, btn) {{
  for (const el of document.querySelectorAll('.filter-btn')) {{ el.classList.remove('active'); }}
  if (btn) btn.classList.add('active');
  for (const row of document.querySelectorAll('tr.finding-row')) {{
    const rSev = row.getAttribute('data-severity') || '';
    row.style.display = (sev === 'all' || rSev === sev) ? '' : 'none';
  }}
}}
</script>
</body>
</html>
"""


def write_html_report(
    run_dir: Path,
    run: RunRecord,
    outcomes: Sequence[ProbeOutcome],
    store: FindingsStore,
    *,
    duration_s: float = 0.0,
    fmap: FeatureMap | None = None,
    ui_cov: FeatureMapCoverage | None = None,
    arch_map: ArchMap | None = None,
    arch_plan: Sequence[RefactorTask] | None = None,
) -> Path:
    """Write standalone interactive HTML report to `run_dir / 'report.html'`."""
    run_dir.mkdir(parents=True, exist_ok=True)
    html_path = run_dir / "report.html"
    html_path.write_text(
        render_html_report(
            run,
            outcomes,
            store,
            duration_s=duration_s,
            fmap=fmap,
            ui_cov=ui_cov,
            arch_map=arch_map,
            arch_plan=arch_plan,
        ),
        encoding="utf-8",
    )
    return html_path
