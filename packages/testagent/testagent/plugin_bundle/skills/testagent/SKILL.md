---
name: testagent
description: Run zero-config repository health checks, Playwright UI Feature Map audits, architecture entropy governance (cycles, duplicates, temporal coupling, SSOT, Axiomatic FR-DP lower-triangular matrix), and independent sandbox refactor verification using TestAgent CLI and MCP tools.
---

# TestAgent Workflow Guide

Use TestAgent as your independent zero-write test runner, UI/UX auditor, and layered + Axiomatic `FR-DP` architecture governance oracle.

## 1. Step-1 Project Triage & One-Click Full Suite

- **Step-1 Project Intake Triage (`testagent plan` / `testagent_plan_check`)**:
  - Profiles a repository with 0 LLM tokens along two orthogonal axes: `rigor` (`prototype | production | high_risk`) and additive capability `traits` (`+code`, `+ui` with Streamlit/Gradio & nested Python UI detection, `+rbac`, `+arch_fr`, `+bench`).
  - MCP: `testagent_plan_check(repo_or_target, confirm=true, rigor?, traits?)`
  - CLI: `testagent plan <repo_or_target> [--rigor prototype|production|high_risk] [--traits +bench,-ui] [--confirm]`
- **Full-suite audit + architecture/FR-DP bundle (recommended one-shot entry point)**:
  - MCP: call `testagent_full_audit` with `repo_or_target`, `mode` (`standard` or `deep`), `include_mermaid=true`, `include_fr_draft_if_missing=true`.
  - MCP built-in prompt: invoke prompt `testagent_full_suite_with_fr` (`repo_or_target`, `mode`).
  - If `<repo>/testagent.arch.toml` is missing or lacks `[[functional_requirements]]`, inspect `arch_governance.starter_arch_toml` (or call `testagent_arch_init_rules(target, with_fr=true)` / `testagent arch init-rules --target <t> --with-fr`), confirm with the user and write `testagent.arch.toml` in your own workspace (`max_cycles = 0`, `entropy_budget_delta = 0`, `fr_transitive = true`, `fr_enforce_declared_order = true`, `[[layers]]`, `[[functional_requirements]]`), commit, and re-run `testagent_full_audit`.
- **Targeted adaptive check** (auto-initializes `TESTAGENT_HOME/<target>/profile.toml` outside the target repo):
  - MCP: `testagent_check(repo_or_target, mode="quick"|"standard"|"deep", focus="all"|"code"|"ui"|"arch")`
  - CLI: `testagent check <repo_or_target> --mode <quick|standard|deep> --focus <all|code|ui|arch>`

## 2. Architecture, FR-DP Matrix & Refactor Closed Loop

1. Inspect dependency graph, entropy metrics, and Axiomatic `FR-DP` design matrix via `testagent_arch_map(target, mermaid=true, fr_matrix=true)` (or `testagent arch map --target <t> --mermaid --fr-matrix`).
2. Fetch prioritized `RefactorTask` items via `testagent_arch_plan(target)` (or `testagent arch plan --target <t>`), including callers, baseline tests, options, deletion checklists, and `needs_human_decision` flags.
3. Enforce layered + lower-triangular `FR-DP` constraints via `<repo>/testagent.arch.toml` or `testagent_arch_init_rules(target, with_fr=true)`.
4. After modifying code in your workspace/worktree and committing, independently verify deletions, zero residual callers, non-regressing entropy (`entropy_budget_delta`), `fr_ok` lower-triangular status, and test suite health inside TestAgent's throwaway sandbox via `testagent_verify_refactor(target, sha, expect_deleted=[...], run_tests=true)`.
5. Built-in MCP prompt: `testagent_refactor_closed_loop(target)`.

## 3. Finding Triage, Sandbox Fix Verification & UI Feature Maps

- List, inspect, or retrieve latest run metrics: `testagent_latest_run`, `testagent_list_findings`, `testagent_get_finding`.
- Suppress accepted risks cleanly: `testagent_set_lifecycle(..., lifecycle="wont_fix", reason="...")`.
- Generate 1-page `[P2]`/`[P1]` Directional Regret human review brief: `testagent_comprehension_brief(target, compare_path?)` | CLI: `testagent brief --target <t> [--compare <diff.json>] [--write]`.
- Run read-only cross-run process reflection or offline `[iff]` replay: `testagent_process_advisor(target, action="analyze"|"replay"|"list", rule_id?, save?)` | CLI: `testagent advisor {analyze,list,replay,approve [--force-override],retire} --target <t>`.
- Verify a claimed bug fix in sandbox: `testagent_verify_fix(target, fingerprint, sha)`.
- Inspect UI coverage or promote visual baselines: `testagent ui map --target <t> --mermaid`, `testagent ui approve-baseline --target <t>`.

## 4. Data-Driven Agent & RAG Benchmarks (`qa.grounded@1` / A/B Compare)

- **Validate spec & preflight gates** (`dataset_hash`, `gold_coverage`, `scorer_selftest`):
  - MCP: `testagent_bench_validate(repo, spec?)` | CLI: `testagent bench validate --repo <dir> [--spec <path>]`
- **Run full benchmark or single arm** (writes no files inside target repo; optional `--out` outside target):
  - MCP: `testagent_bench_run(repo, spec?, arm?, out?)` | CLI: `testagent bench run --repo <dir> [--arm <name>] [--out <result.json>]`
- **Compare two saved result JSONs** (enforces identical `spec_hash`, Directional Regret `regret_queue`, optional `Soft-HURT`/`strict_non_regression` + `L2` cost + noise gates, and optional `target` memory bridge):
  - MCP: `testagent_bench_compare(baseline, candidate, gate_mode?, target?, out?, arm_baseline?, arm_candidate?)` | CLI: `testagent bench compare <baseline.json> <candidate.json> [--gate-mode none|soft_hurt|strict_non_regression] [--target <t>] [--out <diff.json>]`
