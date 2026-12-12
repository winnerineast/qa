"""Stdlib JSON-RPC 2.0 stdio MCP server exposing TestAgent findings and sandbox fix checks."""

from __future__ import annotations

import json
import subprocess
import sys
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any, TextIO

from testagent.config import derive_target_name, load_target_profile
from testagent.contracts import Finding, TargetProfile
from testagent.repo_reader import resolve_ref
from testagent.sandbox import ExecSandbox, runner
from testagent.store import FindingsStore

_TOOLS: list[dict[str, Any]] = [
    {
        "name": "testagent_list_findings",
        "description": "List stored findings for a target, filtered by status, severity, or lifecycle.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "status": {"type": "string"},
                "severity": {"type": "string"},
                "lifecycle": {"type": "string"},
                "limit": {"type": "integer", "default": 50},
            },
            "required": ["target"],
        },
    },
    {
        "name": "testagent_get_finding",
        "description": "Retrieve full finding metadata and evidence by fingerprint.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "fingerprint": {"type": "string"},
            },
            "required": ["target", "fingerprint"],
        },
    },
    {
        "name": "testagent_latest_run",
        "description": "Return metadata and egress ledger summary for the latest TestAgent run.",
        "inputSchema": {
            "type": "object",
            "properties": {"target": {"type": "string"}},
            "required": ["target"],
        },
    },
    {
        "name": "testagent_verify_fix",
        "description": "Re-run a finding's repro command in an isolated sandbox and update its lifecycle.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "fingerprint": {"type": "string"},
                "sha": {"type": "string"},
            },
            "required": ["target", "fingerprint"],
        },
    },
    {
        "name": "testagent_set_lifecycle",
        "description": "Update a finding's triage lifecycle (e.g., wont_fix, verified_fixed, open/reported).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "fingerprint": {"type": "string"},
                "lifecycle": {
                    "type": "string",
                    "enum": ["new", "reported", "fix_claimed", "verified_fixed", "regressed", "wont_fix"],
                },
                "reason": {"type": "string"},
            },
            "required": ["target", "fingerprint", "lifecycle"],
        },
    },
    {
        "name": "testagent_arch_map",
        "description": "Return persisted ArchMap entropy metrics, dependency cycles, FR-DP matrix, and optional Mermaid graph.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "mermaid": {"type": "boolean", "default": False},
                "fr_matrix": {"type": "boolean", "default": False},
            },
            "required": ["target"],
        },
    },
    {
        "name": "testagent_arch_plan",
        "description": "Return prioritized RefactorTask pool with callers, baseline tests, options, and deletion checklists.",
        "inputSchema": {
            "type": "object",
            "properties": {"target": {"type": "string"}},
            "required": ["target"],
        },
    },
    {
        "name": "testagent_verify_refactor",
        "description": "Verify deleted modules, zero residual callers, entropy delta, and test suite in an isolated sandbox.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "sha": {"type": "string"},
                "expect_deleted": {"type": "array", "items": {"type": "string"}},
                "run_tests": {"type": "boolean", "default": False},
            },
            "required": ["target"],
        },
    },
    {
        "name": "testagent_check",
        "description": "Run a zero-config adaptive check (code, UI, and/or architecture) against a repository or target.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_or_target": {"type": "string"},
                "mode": {"type": "string", "enum": ["quick", "standard", "deep"], "default": "quick"},
                "focus": {"type": "string", "enum": ["all", "code", "ui", "arch"], "default": "all"},
                "target": {"type": "string"},
                "fail_on": {"type": "string", "enum": ["critical", "high", "medium", "low"]},
                "dry_run": {"type": "boolean", "default": False},
            },
            "required": ["repo_or_target"],
        },
    },
    {
        "name": "testagent_arch_init_rules",
        "description": (
            "Infer starter layered and optional Axiomatic FR-DP lower-triangular testagent.arch.toml rules "
            "(read-only; returns TOML text without modifying the target repository)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "with_fr": {"type": "boolean", "default": True},
            },
            "required": ["target"],
        },
    },
    {
        "name": "testagent_full_audit",
        "description": (
            "One-click full-suite audit (tests, lint, guardrails, UI Feature Map, architecture entropy, "
            "and Axiomatic FR-DP matrix): runs testagent_check(focus='all') and bundles latest run metadata, "
            "top findings, ArchMap + Mermaid + FR-DP matrix, RefactorTask pool, and starter FR-DP governance "
            "rules if missing."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_or_target": {"type": "string"},
                "mode": {"type": "string", "enum": ["quick", "standard", "deep"], "default": "standard"},
                "target": {"type": "string"},
                "fail_on": {"type": "string", "enum": ["critical", "high", "medium", "low"]},
                "include_mermaid": {"type": "boolean", "default": True},
                "include_fr_draft_if_missing": {"type": "boolean", "default": True},
                "findings_limit": {"type": "integer", "default": 30},
            },
            "required": ["repo_or_target"],
        },
    },
    {
        "name": "testagent_bench_validate",
        "description": (
            "Parse a target bench/*.bench.toml spec read-only and run preflight gates "
            "(dataset_hash, gold_coverage, scorer_selftest) without scoring."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {"type": "string"},
                "spec": {"type": "string"},
            },
            "required": ["repo"],
        },
    },
    {
        "name": "testagent_bench_run",
        "description": (
            "Execute a data-driven Agent/RAG benchmark (retrieval.recall_at_k@1, classification.accuracy@1, "
            "or qa.grounded@1) strictly read-only against a target repository and return a sanitized scorecard "
            "(aggregates, group breakdown, telemetry, and anonymized case_rows)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo": {"type": "string"},
                "spec": {"type": "string"},
                "arm": {"type": "string"},
                "out": {"type": "string"},
            },
            "required": ["repo"],
        },
    },
    {
        "name": "testagent_plan_check",
        "description": (
            "Step-1 Project Intake Triage (0 LLM tokens): profile a repository structurally into orthogonal "
            "rigor (prototype|production|high_risk) and capability traits (+code,+ui,+rbac,+arch_fr,+bench), "
            "emit a Triage Card, and persist confirmation strictly under TESTAGENT_HOME."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_or_target": {"type": "string"},
                "target": {"type": "string"},
                "rigor": {"type": "string", "enum": ["prototype", "production", "high_risk"]},
                "traits": {"type": "string"},
                "confirm": {"type": "boolean", "default": False},
                "mode": {"type": "string", "enum": ["quick", "standard", "deep"], "default": "standard"},
                "focus": {"type": "string", "enum": ["all", "code", "ui", "arch"], "default": "all"},
                "allow_cloud": {"type": "boolean", "default": False},
            },
            "required": ["repo_or_target"],
        },
    },
    {
        "name": "testagent_comprehension_brief",
        "description": (
            "Generate a bounded 1-page zero-content Human Comprehension Brief summarizing scope/FR-DP deltas, "
            "invariant ledger status, bench compare group deltas, dead-end warnings, and human decision items."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "run_id": {"type": "string"},
                "compare_path": {"type": "string"},
                "write": {"type": "boolean", "default": False},
            },
            "required": ["target"],
        },
    },
    {
        "name": "testagent_process_advisor",
        "description": (
            "Run read-only cross-run Process Advisor or offline Standing Verification Rule replay "
            "over zero-content FindingsStore telemetry (no source/diffs)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "action": {"type": "string", "enum": ["analyze", "replay", "list"], "default": "analyze"},
                "rule_id": {"type": "string"},
                "save": {"type": "boolean", "default": False},
            },
            "required": ["target"],
        },
    },
    {
        "name": "testagent_bench_compare",
        "description": (
            "Compare two saved benchmark result JSON files sharing the same spec_hash and return paired "
            "bootstrap confidence intervals, McNemar p-values, group deltas, telemetry deltas, "
            "regressed_case_ids, and optional Soft-HURT/L2/noise promotion gate verdicts."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "baseline": {"type": "string"},
                "candidate": {"type": "string"},
                "arm_baseline": {"type": "string"},
                "arm_candidate": {"type": "string"},
                "spec": {"type": "string"},
                "gate_mode": {"type": "string", "enum": ["none", "soft_hurt", "strict_non_regression"]},
                "noise_floor": {"type": "number"},
                "control_groups": {"type": "array", "items": {"type": "string"}},
                "token_budget_base": {"type": "number"},
                "token_budget_slope": {"type": "number"},
                "latency_p95_budget_base_ms": {"type": "number"},
                "latency_p95_budget_slope_ms": {"type": "number"},
                "target": {"type": "string"},
                "model_id": {"type": "string"},
                "out": {"type": "string"},
            },
            "required": ["baseline", "candidate"],
        },
    },
]

SUITE_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "testagent_plan_check",
        "testagent_check",
        "testagent_full_audit",
        "testagent_arch_map",
        "testagent_arch_plan",
        "testagent_verify_refactor",
        "testagent_verify_fix",
        "testagent_bench_run",
        "testagent_bench_compare",
    }
)
_VALID_MCP_PROFILES: frozenset[str] = frozenset({"standalone", "suite"})

_PROMPTS: list[dict[str, Any]] = [
    {
        "name": "testagent_full_suite_with_fr",
        "description": (
            "Orchestrate one-click full-suite audit + strict architecture and Axiomatic FR-DP lower-triangular "
            "governance, followed by finding inspection, triage, and post-change sandbox verification."
        ),
        "arguments": [
            {
                "name": "repo_or_target",
                "description": "Target name or absolute repository path.",
                "required": True,
            },
            {
                "name": "mode",
                "description": "Check depth: quick, standard (default), or deep.",
                "required": False,
            },
        ],
    },
    {
        "name": "testagent_refactor_closed_loop",
        "description": (
            "Inspect ArchMap + FR-DP matrix + RefactorTask pool before refactoring, then verify deletions, "
            "zero residual callers, entropy budget delta, and FR-DP constraints in sandbox after committing."
        ),
        "arguments": [
            {
                "name": "target",
                "description": "Registered TestAgent target name.",
                "required": True,
            },
        ],
    },
]


def _render_prompt_text(name: str, args: dict[str, Any]) -> str:
    if name == "testagent_full_suite_with_fr":
        repo_or_target = str(args.get("repo_or_target") or "").strip()
        mode = str(args.get("mode") or "standard").strip() or "standard"
        return (
            f"Run a full TestAgent audit with strict architecture + Axiomatic FR-DP governance on `{repo_or_target}`:\n"
            f"1. Call `testagent_full_audit` with `repo_or_target=\"{repo_or_target}\"`, `mode=\"{mode}\"`, "
            "`include_mermaid=true`, `include_fr_draft_if_missing=true`.\n"
            "2. Check `arch_governance.has_fr_matrix` and `arch_governance.rules_file`. If missing and "
            "`starter_arch_toml` was returned (or via `testagent_arch_init_rules(with_fr=true)`), review and "
            "confirm writing `<repo>/testagent.arch.toml` (`max_cycles = 0`, `entropy_budget_delta = 0`, "
            "`[[layers]]`, and lower-triangular `[[functional_requirements]]`) in your own workspace, commit it, "
            "and re-run `testagent_full_audit` to enforce the strict gate.\n"
            "3. Inspect `arch_map` (`fr_matrix` status, cycles, layer violations) and `arch_plan.tasks`.\n"
            "4. Review `findings`; call `testagent_get_finding` on top high/critical items and summarize a "
            "fix/triage/refactor action plan before editing code.\n"
            "5. Record accepted risks with `testagent_set_lifecycle`; after committing code fixes or module "
            "deletions, independently verify with `testagent_verify_fix` and `testagent_verify_refactor`."
        )
    if name == "testagent_refactor_closed_loop":
        target = str(args.get("target") or "").strip()
        return (
            f"Execute TestAgent closed-loop architecture & FR-DP refactor verification for target `{target}`:\n"
            f"1. Call `testagent_arch_map(target=\"{target}\", mermaid=true, fr_matrix=true)` to inspect cycles, "
            "entropy metrics, layer violations, and FR-DP matrix status.\n"
            f"2. Call `testagent_arch_plan(target=\"{target}\")` to inspect callers, baseline tests, options, and "
            "deletion checklists.\n"
            "3. Perform the refactor in your own workspace/worktree (keeping TestAgent target-isolated) and commit.\n"
            f"4. Call `testagent_verify_refactor(target=\"{target}\", sha=\"HEAD\", expect_deleted=[...], "
            "run_tests=true)` to verify deleted legacy modules, zero residual callers, `entropy_budget_delta`, "
            "and `fr_ok`."
        )
    raise KeyError(name)


class McpServer:
    """In-process MCP JSON-RPC dispatcher for TestAgent tools."""

    def __init__(
        self,
        *,
        profile_loader: Callable[[str], TargetProfile] | None = None,
        check_runner: Callable[..., tuple[int, str]] | None = None,
        plan_runner: Callable[..., tuple[int, dict[str, Any], str]] | None = None,
        profile: str = "standalone",
    ) -> None:
        normalized_profile = str(profile or "standalone").strip().lower()
        if normalized_profile not in _VALID_MCP_PROFILES:
            raise ValueError(f"Unknown MCP profile '{profile}': expected 'standalone' or 'suite'")
        self._load_profile = profile_loader or load_target_profile
        self._check_runner = check_runner
        self._plan_runner = plan_runner
        self._profile = normalized_profile

    def _visible_tools(self) -> list[dict[str, Any]]:
        if self._profile == "suite":
            return [t for t in _TOOLS if t["name"] in SUITE_TOOL_NAMES]
        return _TOOLS

    @staticmethod
    def _opt_float(args: dict[str, Any], key: str) -> float | None:
        val = args.get(key)
        return float(val) if val is not None else None

    @staticmethod
    def _handle_bench_compare(args: dict[str, Any]) -> dict[str, Any]:
        from testagent.bench import (
            compare_result_files,
            record_bench_compare_to_target,
            render_compare_markdown,
            render_json,
            resolve_compare_gate_config,
        )

        base_arg = str(args.get("baseline") or "").strip()
        cand_arg = str(args.get("candidate") or "").strip()
        if not base_arg or not cand_arg:
            raise ValueError("Missing required 'baseline' or 'candidate' argument")
        base_path = Path(base_arg).resolve()
        cand_path = Path(cand_arg).resolve()
        if not base_path.is_file():
            raise ValueError(f"baseline result file not found: {base_arg}")
        if not cand_path.is_file():
            raise ValueError(f"candidate result file not found: {cand_arg}")
        spec_arg = str(args.get("spec") or "").strip()
        spec_path: Path | None = None
        if spec_arg:
            spec_path = Path(spec_arg).resolve()
            if not spec_path.is_file():
                raise ValueError(f"spec file not found: {spec_arg}")

        gate_mode = str(args["gate_mode"]).strip() if args.get("gate_mode") is not None else None
        gate_cfg = resolve_compare_gate_config(
            spec_path=spec_path,
            gate_mode=gate_mode,
            noise_floor=McpServer._opt_float(args, "noise_floor"),
            control_groups=args.get("control_groups"),
            token_budget_base=McpServer._opt_float(args, "token_budget_base"),
            token_budget_slope=McpServer._opt_float(args, "token_budget_slope"),
            latency_p95_budget_base_ms=McpServer._opt_float(args, "latency_p95_budget_base_ms"),
            latency_p95_budget_slope_ms=McpServer._opt_float(args, "latency_p95_budget_slope_ms"),
        )
        diff = compare_result_files(
            base_path,
            cand_path,
            arm_baseline=str(args.get("arm_baseline") or "").strip() or None,
            arm_candidate=str(args.get("arm_candidate") or "").strip() or None,
            gate_config=gate_cfg,
        )
        target_arg = str(args.get("target") or "").strip()
        if target_arg:
            record_bench_compare_to_target(
                target_arg,
                diff,
                model_id=str(args.get("model_id") or "unknown"),
            )
        out_arg = str(args.get("out") or "").strip()
        out_path: Path | None = None
        if out_arg:
            out_path = Path(out_arg).resolve()
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(render_json(diff), encoding="utf-8", newline="\n")
        return {
            "spec_hash": diff["spec_hash"],
            "out": str(out_path) if out_path is not None else None,
            "overall_gate": diff.get("overall_gate"),
            "markdown": render_compare_markdown(diff),
            "diff": diff,
        }

    def _handle_process_advisor(self, args: dict[str, Any]) -> dict[str, Any]:
        from testagent.feedback.process_advisor import (
            analyze_process_history,
            collect_process_aggregates,
            load_standing_rules,
            replay_standing_rules_for_target,
            save_standing_rules,
        )

        target_arg = str(args.get("target") or "").strip()
        if not target_arg:
            raise ValueError("Missing required 'target' argument")
        action = str(args.get("action") or "analyze").strip().lower()
        if action not in ("analyze", "replay", "list"):
            raise ValueError(f"Unsupported process advisor action: {action!r}")

        existing = load_standing_rules(target_arg)
        if action == "list":
            return {
                "target": target_arg,
                "standing_rules": [r.model_dump(mode="json") for r in existing],
            }
        if action == "replay":
            rid = str(args.get("rule_id") or "").strip() or None
            try:
                reports = replay_standing_rules_for_target(target_arg, rule_id=rid)
            except KeyError as exc:
                raise ValueError(str(exc)) from exc
            return {
                "target": target_arg,
                "reports": [rep.model_dump(mode="json") for rep in reports],
            }

        with FindingsStore(target_arg) as store:
            agg = collect_process_aggregates(store)
        report = analyze_process_history(agg, existing_rules=existing)
        all_rules = [*existing, *report.proposed_rules]
        if bool(args.get("save")) and (report.proposed_rules or report.retirement_candidates):
            save_standing_rules(target_arg, all_rules)
        return {
            "target": target_arg,
            "report": report.model_dump(mode="json"),
            "standing_rules": [r.model_dump(mode="json") for r in all_rules],
        }

    def _call_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "testagent_plan_check":
            if self._plan_runner is None:
                raise RuntimeError("testagent_plan_check requires plan_runner wiring")
            repo_or_target = str(args.get("repo_or_target") or "").strip()
            if not repo_or_target:
                raise ValueError("Missing required 'repo_or_target' argument")
            _, payload, card = self._plan_runner(
                repo_or_target,
                target_name=args.get("target"),
                rigor=args.get("rigor"),
                traits=args.get("traits"),
                confirm=bool(args.get("confirm")),
                mode=str(args.get("mode") or "standard").strip(),
                focus=str(args.get("focus") or "all").strip(),
                allow_cloud=bool(args.get("allow_cloud")),
            )
            payload["card"] = card
            return payload

        if name == "testagent_check":
            if self._check_runner is None:
                raise RuntimeError("testagent_check requires check_runner wiring")
            repo_or_target = str(args.get("repo_or_target") or "").strip()
            if not repo_or_target:
                raise ValueError("Missing required 'repo_or_target' argument")
            mode = str(args.get("mode") or "quick").strip()
            focus = str(args.get("focus") or "all").strip()
            rc, summary = self._check_runner(
                repo_or_target,
                mode=mode,
                focus=focus,
                target_name=args.get("target"),
                fail_on=args.get("fail_on"),
                dry_run=bool(args.get("dry_run")),
            )
            return {
                "repo_or_target": repo_or_target,
                "mode": mode,
                "focus": focus,
                "exit_code": rc,
                "summary": summary,
            }

        if name == "testagent_full_audit":
            if self._check_runner is None:
                raise RuntimeError("testagent_full_audit requires check_runner wiring")
            repo_or_target = str(args.get("repo_or_target") or "").strip()
            if not repo_or_target:
                raise ValueError("Missing required 'repo_or_target' argument")
            mode = str(args.get("mode") or "standard").strip()
            explicit_target = str(args.get("target") or "").strip()
            rc, summary = self._check_runner(
                repo_or_target,
                mode=mode,
                focus="all",
                target_name=explicit_target or None,
                fail_on=args.get("fail_on"),
                dry_run=False,
            )
            if explicit_target:
                target_id = explicit_target
            else:
                cand_path = Path(repo_or_target)
                target_id = derive_target_name(cand_path) if cand_path.is_dir() else repo_or_target
            prof = self._load_profile(target_id)

            findings_limit = int(args.get("findings_limit") or 30)
            with FindingsStore(prof.name) as store:
                runs = store.list_runs(limit=1)
                latest_run = runs[0] if runs else None
                egress_count = len(store.list_egress_for_run(latest_run["run_id"])) if latest_run else 0
                findings = store.list_findings(limit=findings_limit)

            from testagent.arch import (
                infer_initial_arch_rules,
                load_arch_map,
                load_effective_arch_config,
                load_latest_refactor_plan,
                render_arch_map_mermaid,
                render_arch_toml,
                render_fr_matrix_markdown,
            )

            amap = load_arch_map(prof.name)
            tasks = load_latest_refactor_plan(prof.name)
            eff_cfg, rules_file = load_effective_arch_config(prof, Path(prof.repo))
            include_mermaid = True if "include_mermaid" not in args else bool(args.get("include_mermaid"))
            include_fr_draft = (
                True
                if "include_fr_draft_if_missing" not in args
                else bool(args.get("include_fr_draft_if_missing"))
            )

            arch_map_payload: dict[str, Any] | None = None
            if amap is not None:
                arch_map_payload = {
                    "target_sha": amap.target_sha,
                    "metrics": amap.metrics.model_dump(),
                    "cycles": amap.cycles,
                    "modules_count": len(amap.modules),
                    "edges_count": len(amap.edges),
                    "fr_matrix_status": amap.fr_matrix.status if amap.fr_matrix is not None else None,
                }
                if include_mermaid:
                    arch_map_payload["mermaid"] = render_arch_map_mermaid(amap)
                if amap.fr_matrix is not None:
                    arch_map_payload["fr_matrix"] = amap.fr_matrix.model_dump()
                    arch_map_payload["fr_matrix_markdown"] = render_fr_matrix_markdown(amap.fr_matrix)

            arch_governance: dict[str, Any] = {
                "rules_file": str(rules_file) if rules_file is not None else None,
                "has_layers": bool(eff_cfg.layers),
                "has_fr_matrix": bool(eff_cfg.functional_requirements),
                "fr_matrix_status": amap.fr_matrix.status if (amap is not None and amap.fr_matrix is not None) else None,
            }
            if include_fr_draft and amap is not None and (rules_file is None or not eff_cfg.functional_requirements):
                arch_governance["starter_arch_toml"] = render_arch_toml(
                    infer_initial_arch_rules(amap, with_fr=True)
                )

            return {
                "target": prof.name,
                "repo": str(prof.repo),
                "mode": mode,
                "focus": "all",
                "exit_code": rc,
                "summary": summary,
                "latest_run": latest_run,
                "egress_count": egress_count,
                "findings_count": len(findings),
                "findings": findings,
                "arch_map": arch_map_payload,
                "arch_plan": {
                    "count": len(tasks),
                    "tasks": [t.model_dump(mode="python") for t in tasks],
                },
                "arch_governance": arch_governance,
                "next_closed_loop_tools": [
                    "testagent_get_finding",
                    "testagent_set_lifecycle",
                    "testagent_verify_fix",
                    "testagent_verify_refactor",
                ],
            }

        if name == "testagent_bench_validate":
            from testagent.bench import load_spec, resolve_spec_path, run_preflight

            repo_arg = str(args.get("repo") or "").strip()
            if not repo_arg:
                raise ValueError("Missing required 'repo' argument")
            repo_res = Path(repo_arg).resolve()
            if not repo_res.is_dir():
                raise ValueError(f"repo is not a directory: {repo_arg}")
            spec_file = resolve_spec_path(repo_res, args.get("spec"))
            spec = load_spec(spec_file)
            outcomes = run_preflight(spec, repo_res)
            return {
                "repo": str(repo_res),
                "spec": str(spec_file),
                "spec_hash": spec.spec_hash(),
                "passed": all(o.passed for o in outcomes),
                "gates": [{"name": o.name, "passed": o.passed, "detail": o.detail} for o in outcomes],
            }

        if name == "testagent_bench_run":
            from testagent.bench import (
                load_spec,
                render_json,
                render_markdown,
                resolve_spec_path,
                result_document,
                run_benchmark,
            )

            repo_arg = str(args.get("repo") or "").strip()
            if not repo_arg:
                raise ValueError("Missing required 'repo' argument")
            repo_res = Path(repo_arg).resolve()
            if not repo_res.is_dir():
                raise ValueError(f"repo is not a directory: {repo_arg}")
            out_arg = str(args.get("out") or "").strip()
            out_path: Path | None = None
            if out_arg:
                out_path = Path(out_arg).resolve()
                if out_path.is_relative_to(repo_res):
                    raise ValueError(f"Refusing to write benchmark result inside target repo: {out_path}")

            spec_file = resolve_spec_path(repo_res, args.get("spec"))
            spec = load_spec(spec_file)
            arm_arg = str(args.get("arm") or "").strip() or None
            result = run_benchmark(spec_file, repo_res, arm=arm_arg)
            document = result_document(result, spec.spec_hash())
            if out_path is not None:
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(render_json(document), encoding="utf-8", newline="\n")
            return {
                "repo": str(repo_res),
                "spec": str(spec_file),
                "spec_hash": spec.spec_hash(),
                "status": result.status,
                "out": str(out_path) if out_path is not None else None,
                "markdown": render_markdown(document),
                "document": document,
            }

        if name == "testagent_bench_compare":
            return self._handle_bench_compare(args)

        if name == "testagent_comprehension_brief":
            from testagent.feedback.comprehension import (
                build_comprehension_brief,
                render_comprehension_brief_markdown,
                write_comprehension_brief,
            )

            target_arg = str(args.get("target") or "").strip()
            if not target_arg:
                raise ValueError("Missing required 'target' argument")
            compare_doc: dict[str, Any] | None = None
            comp_raw = str(args.get("compare_path") or "").strip()
            if comp_raw:
                comp_path = Path(comp_raw).resolve()
                if not comp_path.is_file():
                    raise ValueError(f"compare_path not found: {comp_raw}")
                compare_doc = json.loads(comp_path.read_text(encoding="utf-8"))
            brief = build_comprehension_brief(
                target_arg,
                run_id=str(args.get("run_id") or "").strip() or None,
                compare_doc=compare_doc,
            )
            md_path = json_path = None
            if bool(args.get("write")):
                md_path, json_path = write_comprehension_brief(target_arg, brief)
            return {
                "target": target_arg,
                "markdown": render_comprehension_brief_markdown(brief),
                "markdown_path": str(md_path) if md_path else None,
                "json_path": str(json_path) if json_path else None,
                "brief": brief.model_dump(mode="json"),
            }

        if name == "testagent_process_advisor":
            return self._handle_process_advisor(args)

        target = str(args.get("target") or "").strip()
        if not target:
            raise ValueError("Missing required 'target' argument")
        prof = self._load_profile(target)

        if name == "testagent_list_findings":
            with FindingsStore(prof.name) as store:
                items = store.list_findings(
                    status=args.get("status"),
                    severity=args.get("severity"),
                    lifecycle=args.get("lifecycle"),
                    limit=int(args.get("limit") or 50),
                )
            return {"target": prof.name, "count": len(items), "findings": items}

        if name == "testagent_get_finding":
            fp = str(args.get("fingerprint") or "").strip()
            if not fp:
                raise ValueError("Missing required 'fingerprint' argument")
            with FindingsStore(prof.name) as store:
                row = store.get_finding_row(fp)
            if row is None:
                raise KeyError(f"Unknown finding fingerprint: '{fp}'")
            row["finding"] = json.loads(row.pop("json"))
            return row

        if name == "testagent_latest_run":
            with FindingsStore(prof.name) as store:
                runs = store.list_runs(limit=1)
                if not runs:
                    return {"target": prof.name, "run": None, "egress_ledger": []}
                latest = runs[0]
                egress = store.list_egress_for_run(latest["run_id"])
            return {"target": prof.name, "run": latest, "egress_ledger": egress}

        if name == "testagent_verify_fix":
            fp = str(args.get("fingerprint") or "").strip()
            if not fp:
                raise ValueError("Missing required 'fingerprint' argument")
            with FindingsStore(prof.name) as store:
                row = store.get_finding_row(fp)
                if row is None:
                    raise KeyError(f"Unknown finding fingerprint: '{fp}'")
                finding = Finding.model_validate_json(row["json"])
                if finding.repro is None or not finding.repro.command:
                    raise ValueError(f"Finding '{fp}' has no executable repro command")
                sha = str(args.get("sha") or "").strip() or resolve_ref(Path(prof.repo), prof.default_ref or "HEAD")
                verify_run_id = f"mcp_verify_{uuid.uuid4().hex[:8]}"

                with ExecSandbox(prof, sha) as exec_dir:
                    if finding.repro.test_patch:
                        app = subprocess.run(
                            ["git", "-C", str(exec_dir), "apply", "--whitespace=nowarn", "-"],
                            cwd=str(exec_dir.parent),
                            input=finding.repro.test_patch.encode("utf-8"),
                            capture_output=True,
                            check=False,
                        )
                        if app.returncode != 0:
                            err_txt = app.stderr.decode("utf-8", errors="replace").strip()
                            raise RuntimeError(f"Failed to stage repro test_patch in sandbox: {err_txt}")
                    if finding.repro.requires_ui_server:
                        from testagent.ui.replay import build_ui_subprocess_env
                        from testagent.ui.server import SandboxAppServer

                        with SandboxAppServer(prof, exec_dir) as ui_base_url:
                            res = runner.run(
                                list(finding.repro.command),
                                cwd=exec_dir,
                                profile=prof,
                                timeout_s=180.0,
                                extra_env=build_ui_subprocess_env(ui_base_url),
                            )
                    else:
                        res = runner.run(list(finding.repro.command), cwd=exec_dir, profile=prof, timeout_s=180.0)

                fixed = res.exit_code == 0 and not res.timed_out
                new_state = "verified_fixed" if fixed else "regressed"
                store.set_lifecycle(fp, new_state, verify_run_id, f"sha={sha[:12]} exit={res.exit_code}")
                return {
                    "target": prof.name,
                    "fingerprint": fp,
                    "target_sha": sha,
                    "fixed": fixed,
                    "lifecycle": new_state,
                    "exit_code": res.exit_code,
                    "timed_out": res.timed_out,
                }

        if name == "testagent_set_lifecycle":
            fp = str(args.get("fingerprint") or "").strip()
            lifecycle = str(args.get("lifecycle") or "").strip()
            reason = str(args.get("reason") or "mcp_triage").strip()
            valid = {"new", "reported", "fix_claimed", "verified_fixed", "regressed", "wont_fix"}
            if not fp:
                raise ValueError("Missing required 'fingerprint' argument")
            if lifecycle not in valid:
                raise ValueError(f"Unsupported lifecycle '{lifecycle}'; expected one of {sorted(valid)}")
            with FindingsStore(prof.name) as store:
                store.set_lifecycle(fp, lifecycle, f"mcp_triage_{uuid.uuid4().hex[:8]}", reason)  # type: ignore[arg-type]
            return {"target": prof.name, "fingerprint": fp, "lifecycle": lifecycle, "reason": reason}

        if name == "testagent_arch_map":
            from testagent.arch import load_arch_map, render_arch_map_mermaid, render_fr_matrix_markdown

            amap = load_arch_map(prof.name)
            if amap is None:
                return {"target": prof.name, "arch_map": None}
            res_map: dict[str, Any] = {
                "target": prof.name,
                "target_sha": amap.target_sha,
                "metrics": amap.metrics.model_dump(),
                "cycles": amap.cycles,
                "modules_count": len(amap.modules),
                "edges_count": len(amap.edges),
                "fr_matrix_status": amap.fr_matrix.status if amap.fr_matrix is not None else None,
            }
            if bool(args.get("mermaid")):
                res_map["mermaid"] = render_arch_map_mermaid(amap)
            if bool(args.get("fr_matrix")) and amap.fr_matrix is not None:
                res_map["fr_matrix"] = amap.fr_matrix.model_dump()
                res_map["fr_matrix_markdown"] = render_fr_matrix_markdown(amap.fr_matrix)
            return res_map

        if name == "testagent_arch_plan":
            from testagent.arch import load_latest_refactor_plan

            tasks = load_latest_refactor_plan(prof.name)
            return {
                "target": prof.name,
                "count": len(tasks),
                "tasks": [t.model_dump(mode="python") for t in tasks],
            }

        if name == "testagent_verify_refactor":
            from testagent.arch import verify_refactor_in_sandbox

            expect_del = [str(x) for x in (args.get("expect_deleted") or []) if x]
            sha_arg = str(args.get("sha") or "").strip() or None
            return verify_refactor_in_sandbox(
                prof,
                sha=sha_arg,
                expect_deleted=expect_del,
                run_tests=bool(args.get("run_tests")),
            )

        if name == "testagent_arch_init_rules":
            from testagent.arch import (
                build_arch_map,
                infer_initial_arch_rules,
                load_arch_map,
                render_arch_toml,
            )

            with_fr = True if "with_fr" not in args else bool(args.get("with_fr"))
            amap = load_arch_map(prof.name)
            repo_path = Path(prof.repo)
            if amap is None:
                sha = resolve_ref(repo_path, prof.default_ref or "HEAD")
                amap, _ = build_arch_map(
                    repo_path,
                    target=prof.name,
                    target_sha=sha,
                    config=prof.arch,
                    extra_exclude_globs=list(prof.files.ignore_review),
                )
            cfg = infer_initial_arch_rules(amap, with_fr=with_fr)
            toml_txt = render_arch_toml(cfg)
            rules_path = repo_path / "testagent.arch.toml"
            return {
                "target": prof.name,
                "with_fr": with_fr,
                "rules_file_exists": rules_path.is_file(),
                "recommended_path": str(rules_path),
                "layers_count": len(cfg.layers),
                "fr_count": len(cfg.functional_requirements),
                "toml": toml_txt,
            }

        raise ValueError(f"Unknown tool: '{name}'")

    def handle_request(self, req: dict[str, Any]) -> dict[str, Any] | None:
        """Process one JSON-RPC 2.0 request object; return None for notifications."""
        msg_id = req.get("id")
        method = str(req.get("method") or "")
        params = req.get("params") or {}

        if msg_id is None:
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": {"name": "testagent", "version": "1.4.0"},
                    "capabilities": {"tools": {}, "prompts": {"listChanged": False}},
                },
            }
        if method == "ping":
            return {"jsonrpc": "2.0", "id": msg_id, "result": {}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": self._visible_tools()}}
        if method == "prompts/list":
            return {"jsonrpc": "2.0", "id": msg_id, "result": {"prompts": _PROMPTS}}
        if method == "prompts/get":
            pname = str(params.get("name") or "").strip()
            pargs = params.get("arguments") or {}
            spec = next((p for p in _PROMPTS if p["name"] == pname), None)
            if spec is None:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {"code": -32602, "message": f"Unknown prompt: '{pname}'"},
                }
            for arg_spec in spec.get("arguments", []):
                if arg_spec.get("required") and not str(pargs.get(arg_spec["name"]) or "").strip():
                    return {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "error": {"code": -32602, "message": f"Missing required prompt argument: '{arg_spec['name']}'"},
                    }
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "description": spec["description"],
                    "messages": [
                        {
                            "role": "user",
                            "content": {"type": "text", "text": _render_prompt_text(pname, pargs)},
                        }
                    ],
                },
            }
        if method == "tools/call":
            tname = str(params.get("name") or "")
            targs = params.get("arguments") or {}
            try:
                if self._profile == "suite" and tname not in SUITE_TOOL_NAMES:
                    raise PermissionError(
                        f"Tool '{tname}' is disabled in profile 'suite'; use 'standalone' profile or CLI"
                    )
                payload = self._call_tool(tname, targs)
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(payload)}],
                        "isError": False,
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}],
                        "isError": True,
                    },
                }

        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }


def serve_stdio(stdin: TextIO | None = None, stdout: TextIO | None = None, *, server: McpServer | None = None) -> int:
    """Serve newline-delimited JSON-RPC 2.0 MCP requests over stdio."""
    in_fh = stdin or sys.stdin
    out_fh = stdout or sys.stdout
    srv = server or McpServer()
    for raw_line in in_fh:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            resp: dict[str, Any] | None = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
        else:
            resp = srv.handle_request(req)
        if resp is not None:
            out_fh.write(json.dumps(resp) + "\n")
            out_fh.flush()
    return 0
