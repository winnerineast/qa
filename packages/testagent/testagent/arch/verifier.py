"""Refactor task pool synthesis, plan persistence, and independent sandbox verification."""

from __future__ import annotations

import json
from pathlib import Path, PurePosixPath
from typing import Any, Sequence
import uuid

from testagent.arch.analyzer import build_arch_map
from testagent.arch.rules import load_effective_arch_config
from testagent.contracts import (
    ArchMap,
    Finding,
    RefactorTask,
    TargetProfile,
)
from testagent.paths import get_target_dir
from testagent.privacy.classify import normalize_relpath
from testagent.repo_reader import resolve_ref
from testagent.sandbox import ExecSandbox, runner
from testagent.store import FindingsStore


def _priority_for_severity(sev: str) -> str:
    if sev in {"critical", "high"}:
        return "P0"
    if sev == "medium":
        return "P1"
    return "P2"


def _discover_test_files(repo_dir: Path) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if not repo_dir.is_dir():
        return out
    for p in sorted(repo_dir.rglob("*")):
        if not p.is_file():
            continue
        rel = normalize_relpath(str(p.relative_to(repo_dir)))
        low = rel.lower()
        if any(seg in low for seg in (".venv/", "venv/", "node_modules/", ".git/")):
            continue
        is_test = (
            low.startswith("tests/")
            or low.startswith("test/")
            or low.endswith(("_test.py", "_test.go"))
            or PurePosixPath(low).name.startswith("test_")
            or ".test." in low
            or ".spec." in low
        )
        if not is_test:
            continue
        txt = p.read_text(encoding="utf-8", errors="replace")
        out.append((rel, txt))
    return out


def _matching_tests(mod_paths: Sequence[str], test_corpus: Sequence[tuple[str, str]]) -> list[str]:
    tokens: list[str] = []
    for mp in mod_paths:
        stem = PurePosixPath(mp).stem
        dotted = mp[:-3].replace("/", ".") if mp.endswith(".py") else mp
        if stem and stem != "__init__":
            tokens.append(stem)
        if dotted:
            tokens.append(dotted)
    matched: list[str] = []
    for test_rel, txt in test_corpus:
        if any(tok in txt for tok in tokens):
            matched.append(test_rel)
    return sorted(matched)[:15]


def _affected_modules_for_finding(f: Finding) -> list[str]:
    mods: list[str] = []
    if f.path:
        mods.append(normalize_relpath(f.path))
    sym = f.symbol or ""
    if sym.startswith("cycle:"):
        for m in sym[6:].split(","):
            if m and m not in mods:
                mods.append(m)
    elif sym.startswith("cochange:"):
        parts = sym.split(":", 2)
        for m in parts[1:]:
            if m and m not in mods:
                mods.append(m)
    elif "->" in sym and not sym.startswith(("env:", "owner:", "dup:", "fr_")):
        for m in sym.split("->", 1):
            m_clean = m.strip()
            if m_clean and m_clean not in mods:
                mods.append(m_clean)
    return mods


def build_deterministic_refactor_tasks(
    arch_map: ArchMap,
    findings: Sequence[Finding],
    repo_dir: Path,
) -> list[RefactorTask]:
    """Build prioritized `RefactorTask` items with callers, baseline tests, options, and checklists."""
    reverse_callers: dict[str, set[str]] = {}
    for edge in arch_map.edges:
        if edge.kind == "import":
            reverse_callers.setdefault(edge.to_module, set()).add(edge.from_module)

    test_corpus = _discover_test_files(repo_dir)
    node_by_id = {n.id: n for n in arch_map.modules}

    tasks: list[RefactorTask] = []
    seen_ids: set[str] = set()
    for f in findings:
        if f.category != "architecture":
            continue
        rule = f.rule_id or "arch_issue"
        if rule == "arch_entropy_regression":
            continue
        task_id = f"task_{f.fingerprint[:10]}"
        if task_id in seen_ids:
            continue
        seen_ids.add(task_id)

        targets = _affected_modules_for_finding(f)
        callers = sorted({c for t in targets for c in reverse_callers.get(t, set()) if c not in targets})
        baseline_tests = _matching_tests([*targets, *callers], test_corpus)
        priority = _priority_for_severity(f.severity)

        options: list[str]
        rec = ""
        checklist: list[str] = []
        rule_snippet: str | None = None
        needs_human = False
        decision_reason = ""

        if rule == "arch_cycle":
            options = [
                "Option A (lowest complexity): Extract shared types/contracts imported by both modules into a lower-layer contract module.",
                "Option B: Invert the dependency using a callback/Protocol so higher-level caller injects behavior.",
            ]
            rec = options[0]
            checklist = [f"Break mutual import across: {', '.join(targets)}", "Run `testagent arch verify-refactor` with max_cycles=0."]
            rule_snippet = "max_cycles = 0"
        elif rule == "arch_layer_violation":
            options = [
                "Option A: Move the shared dependency down to the target layer or inject an interface.",
                "Option B (human decision): Explicitly allow the edge in `testagent.arch.toml` if the boundary changed intentionally.",
            ]
            rec = options[0]
            checklist = [f"Remove forbidden cross-layer import in {targets[0] if targets else ''}"]
            rule_snippet = "# Enforce via [[layers]] allow_imports_from / forbid_imports_from"
            needs_human = True
            decision_reason = "Verify whether boundary rule should be enforced or intentionally updated."
        elif rule == "arch_duplicate_impl":
            options = [
                "Option A (canonical): Extract one parameterized canonical helper and migrate all callers.",
                "Option B: Leave separate if domain semantics truly diverge (document rationale).",
            ]
            rec = options[0]
            checklist = [
                "Choose canonical owner module and consolidate duplicate functions.",
                "Update all callers and delete the redundant duplicate copy.",
            ]
        elif rule in {"arch_shallow_module", "arch_dead_module"}:
            options = [
                f"Option A (deletion test): Inline/migrate {len(callers)} caller(s) directly to underlying target and delete wrapper/dead module.",
                "Option B: Keep module only if it encapsulates an external boundary that genuinely hides complexity.",
            ]
            rec = options[0]
            checklist = [
                f"Migrate callers ({', '.join(callers) or 'none'}) directly to canonical implementation.",
                *(f"Delete obsolete module `{t}` and confirm zero residual importers." for t in targets),
            ]
            if targets and targets[0] in node_by_id and len(node_by_id[targets[0]].exported_symbols) >= 5 and callers:
                needs_human = True
                decision_reason = "Module exposes multiple public symbols to callers; confirm external API deprecation."
        elif rule == "arch_ssot_drift":
            options = [
                "Option A (SSOT): Centralize config/concept reads into one canonical module declared in `[[canonical_owners]]`.",
            ]
            rec = options[0]
            checklist = ["Consolidate direct reads into canonical owner module and register `[[canonical_owners]]` rule."]
            rule_snippet = "[[canonical_owners]]"
        elif rule == "arch_fr_coupled":
            options = [
                "Option A (Axiomatic Independence): Extract shared dependency into a foundational lower-level DP or invert cross-FR imports via an interface.",
                "Option B: Split mutually coupled FR modules along clean DP ownership boundaries so no overlapping dp_globs remain.",
            ]
            rec = options[0]
            checklist = [
                "Break mutual dependency in `suggested_break_edges` so the FR-DP matrix has a valid lower-triangular order.",
                "Verify with `testagent arch verify-refactor` that `fr_coupled_groups == 0`.",
            ]
            rule_snippet = "[[functional_requirements]]"
        elif rule == "arch_fr_upper_triangle":
            options = [
                "Option A: Remove or invert the upper-triangle import so lower-numbered FRs stay independent of higher-numbered DPs.",
                "Option B (human decision): Reorder `[[functional_requirements]]` declarations in `testagent.arch.toml` to match topological foundation order.",
            ]
            rec = options[0]
            checklist = ["Decouple upper-triangle witness path or align declared FR order with `reordered_order`."]
            needs_human = True
            decision_reason = "Confirm whether to break code dependency or update declared FR ordering in testagent.arch.toml."
        elif rule == "arch_fr_unmapped":
            options = [
                "Option A: Update `dp_globs` on the unmapped `[[functional_requirements]]` entry to point at its canonical implementation modules.",
            ]
            rec = options[0]
            checklist = ["Fix empty `dp_globs` pattern in `testagent.arch.toml`."]
            rule_snippet = "[[functional_requirements]]"
        else:
            options = [
                "Option A: Co-locate tightly coupled logic or split by cohesive ownership boundary.",
            ]
            rec = options[0]
            checklist = [f"Review module boundaries for {', '.join(targets)}."]

        tasks.append(
            RefactorTask(
                task_id=task_id,
                title=f.title,
                rule_id=rule,
                priority=priority,  # type: ignore[arg-type]
                target_modules=targets,
                callers=callers,
                baseline_tests=baseline_tests,
                options=options,
                recommended_option=rec,
                deletion_checklist=checklist,
                proposed_arch_rule=rule_snippet,
                needs_human_decision=needs_human,
                decision_reason=decision_reason,
            )
        )
    prio_order = {"P0": 0, "P1": 1, "P2": 2}
    return sorted(tasks, key=lambda t: (prio_order.get(t.priority, 9), t.rule_id, t.task_id))


def save_refactor_plan(target: str, run_id: str, tasks: Sequence[RefactorTask]) -> tuple[Path, Path]:
    """Persist prioritized refactor tasks to `TESTAGENT_HOME/<target>/arch/latest_plan.json` and run dir."""
    tdir = get_target_dir(target)
    latest_path = tdir / "arch" / "latest_plan.json"
    run_path = tdir / "runs" / run_id / "arch_plan.json"
    payload = json.dumps([t.model_dump(mode="python") for t in tasks], indent=2)
    for out_p in (latest_path, run_path):
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(payload, encoding="utf-8")
    return latest_path, run_path


def load_latest_refactor_plan(target: str) -> list[RefactorTask]:
    """Load persisted refactor task pool for `target`, returning [] when absent."""
    latest_path = get_target_dir(target) / "arch" / "latest_plan.json"
    if not latest_path.is_file():
        return []
    raw = json.loads(latest_path.read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        return []
    return [RefactorTask.model_validate(item) for item in raw]


def verify_refactor_in_sandbox(
    profile: TargetProfile,
    *,
    sha: str | None = None,
    expect_deleted: Sequence[str] = (),
    run_tests: bool = True,
) -> dict[str, Any]:
    """Independently verify refactor outcome in an isolated read-only ExecSandbox."""
    repo_path = Path(profile.repo)
    target_sha = sha or resolve_ref(repo_path, profile.default_ref or "HEAD")
    run_id = f"vref_{uuid.uuid4().hex[:8]}"

    with FindingsStore(profile.name) as store:
        prev_baseline = store.last_arch_baseline()
        with ExecSandbox(profile, target_sha) as exec_dir:
            cfg, rules_path = load_effective_arch_config(profile, exec_dir)
            arch_map, _meta = build_arch_map(
                exec_dir,
                target=profile.name,
                target_sha=target_sha,
                config=cfg,
                git_source_dir=repo_path if repo_path.is_dir() else exec_dir,
                extra_exclude_globs=list(profile.files.ignore_review),
            )

            normalized_deleted = [normalize_relpath(p) for p in expect_deleted if p.strip()]
            still_existing = [rel for rel in normalized_deleted if (exec_dir / rel).exists()]
            residual_importers: dict[str, list[str]] = {}
            for rel in normalized_deleted:
                importers = sorted(
                    {e.from_module for e in arch_map.edges if e.kind == "import" and e.to_module == rel}
                )
                if importers:
                    residual_importers[rel] = importers

            tests_ok = True
            tests_summary: dict[str, Any] = {"skipped": True}
            if run_tests and profile.commands.full_suite:
                junit_tmp: Path | None = None
                cmd: list[str] = []
                if any("{junit_out}" in tok for tok in profile.commands.full_suite):
                    junit_tmp = exec_dir.parent / f".ta_vref_{run_id}.xml"
                for tok in profile.commands.full_suite:
                    cmd.append(tok.replace("{junit_out}", str(junit_tmp)) if junit_tmp is not None else tok)
                try:
                    res = runner.run(cmd, cwd=exec_dir, profile=profile, timeout_s=600.0)
                    tests_ok = (res.exit_code == 0) and (not res.timed_out)
                    tests_summary = {
                        "exit_code": res.exit_code,
                        "timed_out": res.timed_out,
                        "duration_s": round(res.duration_s, 3),
                    }
                finally:
                    if junit_tmp is not None and junit_tmp.exists():
                        junit_tmp.unlink()

    entropy_after = arch_map.metrics.entropy_score
    entropy_before = int(prev_baseline["entropy_score"]) if prev_baseline is not None else None
    entropy_delta = (entropy_after - entropy_before) if entropy_before is not None else None
    entropy_ok = True if entropy_delta is None else (entropy_delta <= cfg.entropy_budget_delta)
    cycles_ok = arch_map.metrics.cycle_count <= cfg.max_cycles
    layers_ok = arch_map.metrics.layer_violations == 0
    fr_ok = (
        arch_map.metrics.fr_coupled_groups == 0
        and arch_map.metrics.fr_upper_violations == 0
        and arch_map.metrics.fr_unmapped == 0
    )
    deleted_verified = (not still_existing) and (not residual_importers)
    passed = deleted_verified and entropy_ok and cycles_ok and layers_ok and fr_ok and tests_ok

    return {
        "target": profile.name,
        "target_sha": target_sha,
        "passed": passed,
        "deleted_verified": deleted_verified,
        "still_existing": still_existing,
        "residual_importers": residual_importers,
        "entropy_before": entropy_before,
        "entropy_after": entropy_after,
        "entropy_delta": entropy_delta,
        "entropy_ok": entropy_ok,
        "cycles_ok": cycles_ok,
        "cycle_count": arch_map.metrics.cycle_count,
        "layers_ok": layers_ok,
        "layer_violations": arch_map.metrics.layer_violations,
        "fr_ok": fr_ok,
        "fr_matrix_status": arch_map.fr_matrix.status if arch_map.fr_matrix is not None else None,
        "fr_coupled_groups": arch_map.metrics.fr_coupled_groups,
        "fr_upper_violations": arch_map.metrics.fr_upper_violations,
        "tests_ok": tests_ok,
        "tests_summary": tests_summary,
        "rules_file": str(rules_path) if rules_path is not None else None,
    }
