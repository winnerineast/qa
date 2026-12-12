"""Deterministic architecture entropy and enforceable rules probe (`arch_audit`)."""

from __future__ import annotations

from pathlib import Path
import subprocess
from typing import Any

from testagent.arch.analyzer import (
    DuplicateCluster,
    TemporalCoupling,
    build_arch_map,
    save_arch_map,
)
from testagent.arch.rules import load_effective_arch_config
from testagent.arch.verifier import build_deterministic_refactor_tasks, save_refactor_plan
from testagent.contracts import Evidence, Finding, Severity
from testagent.privacy.classify import normalize_relpath
from testagent.probes.base import ProbeContext, ProbeOutcome, make_fingerprint


def _changed_files_for_diff(exec_dir: Path, diff_range: str | None) -> tuple[set[str] | None, str]:
    eff_range = diff_range
    if not eff_range:
        chk = subprocess.run(
            ["git", "-C", str(exec_dir), "rev-parse", "--verify", "HEAD~1"],
            cwd=str(exec_dir.parent),
            capture_output=True,
            text=True,
            check=False,
        )
        if chk.returncode != 0:
            return None, "no_parent_commit"
        eff_range = "HEAD~1..HEAD"

    proc = subprocess.run(
        ["git", "-C", str(exec_dir), "diff", "--name-only", eff_range],
        cwd=str(exec_dir.parent),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        return None, eff_range
    files = {normalize_relpath(ln.strip()) for ln in proc.stdout.splitlines() if ln.strip()}
    return files, eff_range


def _arch_finding(
    *,
    rule_id: str,
    severity: Severity,
    title: str,
    path: str | None,
    line_start: int | None,
    line_end: int | None,
    symbol: str | None,
    detail: str,
    target_sha: str,
) -> Finding:
    return Finding(
        fingerprint=make_fingerprint("arch_audit", rule_id, path, symbol),
        probe="arch_audit",
        category="architecture",
        severity=severity,
        title=title,
        path=path,
        line_start=line_start,
        line_end=line_end,
        symbol=symbol,
        rule_id=rule_id,
        evidence=[Evidence(kind="code_location", detail=detail)],
        repro=None,
        status="proven",
        sources=["arch_audit"],
        target_sha=target_sha,
    )


class ArchAuditProbe:
    """Runs deterministic Tree-sitter ArchMap analysis and enforces architecture rules."""

    name = "arch_audit"

    def run(self, ctx: ProbeContext) -> ProbeOutcome:
        cfg, rules_path = load_effective_arch_config(ctx.profile, ctx.exec_dir)
        if not cfg.enabled:
            return ProbeOutcome(
                probe=self.name,
                status="skipped_by_policy",
                findings=[],
                summary={"reason": "arch_disabled"},
            )

        repo_path = Path(ctx.profile.repo)
        git_src = repo_path if repo_path.is_dir() else ctx.exec_dir
        arch_map, meta = build_arch_map(
            ctx.exec_dir,
            target=ctx.profile.name,
            target_sha=ctx.target_sha,
            config=cfg,
            git_source_dir=git_src,
            extra_exclude_globs=list(ctx.profile.files.ignore_review),
        )
        map_file = save_arch_map(arch_map)

        prev_baseline = ctx.store.last_arch_baseline()
        ctx.store.record_arch_baseline(run_id=ctx.run_id, sha=ctx.target_sha, metrics=arch_map.metrics)

        tagged: list[tuple[Finding, set[str]]] = []

        # 1. Dependency cycles above max_cycles
        if len(arch_map.cycles) > cfg.max_cycles:
            for cyc in arch_map.cycles:
                cyc_str = " -> ".join(cyc + [cyc[0]])
                tagged.append(
                    (
                        _arch_finding(
                            rule_id="arch_cycle",
                            severity="high",
                            title=f"Dependency cycle across {len(cyc)} module(s): {cyc[0]}",
                            path=cyc[0],
                            line_start=None,
                            line_end=None,
                            symbol="cycle:" + ",".join(cyc),
                            detail=f"Strongly connected cycle detected: {cyc_str}",
                            target_sha=ctx.target_sha,
                        ),
                        set(cyc),
                    )
                )

        # 2. Declarative layer boundary violations
        for edge in arch_map.edges:
            if edge.kind == "import" and edge.layer_violation:
                tagged.append(
                    (
                        _arch_finding(
                            rule_id="arch_layer_violation",
                            severity="high",
                            title=f"Layer violation: {edge.from_module} -> {edge.to_module}",
                            path=edge.from_module,
                            line_start=None,
                            line_end=None,
                            symbol=f"{edge.from_module}->{edge.to_module}",
                            detail=edge.layer_violation,
                            target_sha=ctx.target_sha,
                        ),
                        {edge.from_module, edge.to_module},
                    )
                )

        # 3. SSOT drift (env keys read in 3+ modules or canonical_owners violation)
        for drift in meta["ssot_drifts"]:
            mods = list(drift.get("modules") or [])
            if not mods:
                continue
            if drift["kind"] == "env_key":
                key = str(drift["key"])
                tagged.append(
                    (
                        _arch_finding(
                            rule_id="arch_ssot_drift",
                            severity="medium",
                            title=f"Env key `{key}` read directly in {len(mods)} modules (SSOT drift)",
                            path=mods[0],
                            line_start=None,
                            line_end=None,
                            symbol=f"env:{key}",
                            detail=f"Modules directly reading `{key}`: {', '.join(mods)}",
                            target_sha=ctx.target_sha,
                        ),
                        set(mods),
                    )
                )
            else:
                concept = str(drift["concept"])
                pat = str(drift["pattern"])
                tagged.append(
                    (
                        _arch_finding(
                            rule_id="arch_ssot_drift",
                            severity="medium",
                            title=f"Canonical owner violation for `{concept}` (`{pat}`) outside owner_globs",
                            path=mods[0],
                            line_start=None,
                            line_end=None,
                            symbol=f"owner:{concept}:{pat}",
                            detail=f"Non-owner modules defining `{pat}`: {', '.join(mods)}",
                            target_sha=ctx.target_sha,
                        ),
                        set(mods),
                    )
                )

        # 4. Structural AST duplicate clusters
        dup_clusters: list[DuplicateCluster] = meta["duplicate_clusters"]
        for cl in dup_clusters:
            mods = sorted({loc[0] for loc in cl.locations})
            m0, l0, l1, fn0 = cl.locations[0]
            locs_desc = ", ".join(f"{m}:{ls}-{le} ({fn})" for m, ls, le, fn in cl.locations[:6])
            tagged.append(
                (
                    _arch_finding(
                        rule_id="arch_duplicate_impl",
                        severity="medium",
                        title=f"Structurally duplicate implementation ({len(cl.locations)} copies across {len(mods)} module(s))",
                        path=m0,
                        line_start=l0,
                        line_end=l1,
                        symbol=f"dup:{cl.digest}",
                        detail=f"Normalized AST cluster {cl.digest}: {locs_desc}",
                        target_sha=ctx.target_sha,
                    ),
                    set(mods),
                )
            )

        # 5. Cross-directory temporal coupling
        couplings: list[TemporalCoupling] = meta["temporal_couplings"]
        for tc in couplings:
            tagged.append(
                (
                    _arch_finding(
                        rule_id="arch_temporal_coupling",
                        severity="medium",
                        title=f"Cross-directory temporal coupling: {tc.module_a} <-> {tc.module_b} ({tc.co_changes} co-changes, {tc.ratio:.0%})",
                        path=tc.module_a,
                        line_start=None,
                        line_end=None,
                        symbol=f"cochange:{tc.module_a}:{tc.module_b}",
                        detail=f"Modified together in {tc.co_changes} commits (ratio={tc.ratio:.2f}). Consider co-locating or extracting shared abstraction.",
                        target_sha=ctx.target_sha,
                    ),
                    {tc.module_a, tc.module_b},
                )
            )

        # 6. God modules, dead modules, shallow wrapper modules
        node_by_id = {n.id: n for n in arch_map.modules}
        for mod_id in meta["god_modules"]:
            node = node_by_id[mod_id]
            tagged.append(
                (
                    _arch_finding(
                        rule_id="arch_god_module",
                        severity="medium",
                        title=f"Oversized god module: {mod_id} ({node.loc} LOC, fan_out={node.fan_out}, symbols={len(node.symbols)})",
                        path=mod_id,
                        line_start=1,
                        line_end=node.loc,
                        symbol=f"god:{mod_id}",
                        detail=f"Module exceeds max_module_loc={cfg.max_module_loc} with fan_out={node.fan_out} and {len(node.symbols)} top-level declarations.",
                        target_sha=ctx.target_sha,
                    ),
                    {mod_id},
                )
            )

        for mod_id in meta["dead_modules"]:
            node = node_by_id[mod_id]
            tagged.append(
                (
                    _arch_finding(
                        rule_id="arch_dead_module",
                        severity="low",
                        title=f"Unreferenced internal module candidate: {mod_id}",
                        path=mod_id,
                        line_start=1,
                        line_end=max(1, node.loc),
                        symbol=f"dead:{mod_id}",
                        detail=f"Zero internal callers (fan_in=0) across {arch_map.metrics.total_modules} modules and not matched as entrypoint/barrel.",
                        target_sha=ctx.target_sha,
                    ),
                    {mod_id},
                )
            )

        for mod_id in meta["shallow_modules"]:
            node = node_by_id[mod_id]
            tagged.append(
                (
                    _arch_finding(
                        rule_id="arch_shallow_module",
                        severity="low",
                        title=f"Shallow pass-through wrapper candidate: {mod_id} ({node.loc} LOC)",
                        path=mod_id,
                        line_start=1,
                        line_end=max(1, node.loc),
                        symbol=f"shallow:{mod_id}",
                        detail=f"Thin wrapper ({node.loc} LOC) delegating directly to internal imports ({', '.join(node.imports[:4])}). Apply Deletion Test.",
                        target_sha=ctx.target_sha,
                    ),
                    {mod_id},
                )
            )

        # 7. Axiomatic FR-DP lower-triangular design matrix checks
        policy_findings: list[Finding] = []
        fr_matrix = arch_map.fr_matrix
        if fr_matrix is not None:
            for fr_id in fr_matrix.unmapped_frs:
                policy_findings.append(
                    _arch_finding(
                        rule_id="arch_fr_unmapped",
                        severity="medium",
                        title=f"Unmapped Functional Requirement `{fr_id}` ({fr_matrix.fr_names.get(fr_id, fr_id)})",
                        path=None,
                        line_start=None,
                        line_end=None,
                        symbol=f"fr_unmapped:{fr_id}",
                        detail=f"No repository modules matched `dp_globs` for `{fr_id}`.",
                        target_sha=ctx.target_sha,
                    )
                )

            coupled_group_map: dict[str, int] = {}
            for gid, grp in enumerate(fr_matrix.coupled_groups):
                for fid in grp:
                    coupled_group_map[fid] = gid
                grp_mods = sorted({m for fid in grp for m in fr_matrix.dp_modules.get(fid, ())})
                grp_breaks = [
                    e
                    for e in fr_matrix.suggested_break_edges
                    if e["row_fr"] in grp and e["col_dp"] in grp
                ]
                break_desc = "; ".join(
                    f"{e['row_fr']}->{e['col_dp']} ({e['relation']}: {' -> '.join(e.get('witness_path') or [])})"
                    for e in grp_breaks[:4]
                )
                tagged.append(
                    (
                        _arch_finding(
                            rule_id="arch_fr_coupled",
                            severity="high",
                            title=f"Coupled FR-DP design group (non-triangularizable): {', '.join(grp)}",
                            path=grp_mods[0] if grp_mods else None,
                            line_start=None,
                            line_end=None,
                            symbol=f"fr_coupled:{','.join(grp)}",
                            detail=(
                                f"Mutual FR dependencies prevent lower-triangular ordering across {grp}. "
                                + (f"Break edges: {break_desc}" if break_desc else "")
                            ).strip(),
                            target_sha=ctx.target_sha,
                        ),
                        set(grp_mods),
                    )
                )

            if cfg.fr_enforce_declared_order:
                for cell in fr_matrix.cells:
                    if not cell.in_declared_upper_triangle:
                        continue
                    g_row = coupled_group_map.get(cell.row_fr)
                    g_col = coupled_group_map.get(cell.col_dp)
                    if g_row is not None and g_row == g_col:
                        continue
                    row_mods = fr_matrix.dp_modules.get(cell.row_fr, ())
                    col_mods = fr_matrix.dp_modules.get(cell.col_dp, ())
                    wpath = " -> ".join(cell.witness_path) if cell.witness_path else "-"
                    tagged.append(
                        (
                            _arch_finding(
                                rule_id="arch_fr_upper_triangle",
                                severity="medium",
                                title=f"FR upper-triangle dependency: {cell.row_fr} depends on later {cell.col_dp} ({cell.relation})",
                                path=row_mods[0] if row_mods else None,
                                line_start=None,
                                line_end=None,
                                symbol=f"fr_upper:{cell.row_fr}->{cell.col_dp}",
                                detail=(
                                    f"Witness ({cell.relation}): {wpath}. "
                                    f"Valid lower-triangular order: {', '.join(fr_matrix.reordered_order)}"
                                ),
                                target_sha=ctx.target_sha,
                            ),
                            set(row_mods) | set(col_mods),
                        )
                    )

        # 8. Entropy regression against previous baseline
        entropy_delta: int | None = None
        if prev_baseline is not None:
            prev_score = int(prev_baseline["entropy_score"])
            entropy_delta = arch_map.metrics.entropy_score - prev_score
            if entropy_delta > cfg.entropy_budget_delta:
                policy_findings.append(
                    _arch_finding(
                        rule_id="arch_entropy_regression",
                        severity="high",
                        title=(
                            f"Architecture entropy regressed: {prev_score} -> "
                            f"{arch_map.metrics.entropy_score} (delta=+{entropy_delta}, budget={cfg.entropy_budget_delta})"
                        ),
                        path=None,
                        line_start=None,
                        line_end=None,
                        symbol="entropy_regression",
                        detail=(
                            f"Previous baseline sha={str(prev_baseline['sha'])[:12]} score={prev_score}; "
                            f"current score={arch_map.metrics.entropy_score}."
                        ),
                        target_sha=ctx.target_sha,
                    )
                )

        filtered_baseline = 0
        diff_scope = "full"
        if ctx.diff_only:
            changed, diff_scope = _changed_files_for_diff(ctx.exec_dir, ctx.diff_range)
            if changed is not None:
                kept: list[Finding] = []
                for finding, affected in tagged:
                    if affected & changed:
                        kept.append(finding)
                    else:
                        filtered_baseline += 1
                findings = policy_findings + kept
            else:
                findings = policy_findings + [f for f, _a in tagged]
        else:
            findings = policy_findings + [f for f, _a in tagged]

        det_tasks = build_deterministic_refactor_tasks(arch_map, findings, ctx.exec_dir)
        plan_latest, _ = save_refactor_plan(ctx.profile.name, ctx.run_id, det_tasks)

        summary: dict[str, Any] = {
            "arch_map_path": str(map_file),
            "arch_plan_path": str(plan_latest),
            "refactor_tasks": len(det_tasks),
            "rules_file": str(rules_path) if rules_path is not None else None,
            "entropy_score": arch_map.metrics.entropy_score,
            "entropy_delta": entropy_delta,
            "diff_scope": diff_scope,
            "filtered_baseline_findings": filtered_baseline,
            "unparsed_files": len(meta["unparsed_files"]),
            "metrics": arch_map.metrics.model_dump(),
        }
        if fr_matrix is not None:
            summary["fr_matrix_status"] = fr_matrix.status
            summary["fr_reordered_order"] = fr_matrix.reordered_order
        return ProbeOutcome(probe=self.name, status="ok", findings=findings, summary=summary)
