---
name: qa
description: Unified Full-Suite workflow coordinating TestAgent (empirical Lab verification) and ReleaseManager (diff review, formal check, and PR/MR release governance) with zero overlap.
---

# QA Full-Suite Workflow

Execute verification in two strictly separated stages: **Lab Proof First (`testagent`) -> Control Plane Gate Second (`relman`)**.

## Stage 1 — Empirical Lab Proof (`testagent`)
1. Run `testagent_plan_check` (zero LLM tokens) to classify `rigor x traits`.
2. Run `testagent_check` (or `testagent_full_audit` when `testagent.arch.toml` is present) inside `testagent`'s read-only sandbox to prove tests, Playwright UI routes, and `FR-DP` constraints.
3. For benchmarked AI/RAG targets, run `testagent_bench_validate`, `testagent_bench_run`, and `testagent_bench_compare`.

## Stage 2 — Diff Hygiene, Formal Proof & Release Gate (`relman`)
1. Run `relman_status` first to verify no global Andon cord is active.
2. Run `relman_run_review` on the local diff (`deslop`, `comment-sicko`, `blast-radius`, `structured-review`, `bot-triage`, `audit-trail`).
3. For critical state machines or core functions, run `relman_formal_check` or `relman_formal_run_start`.
4. Evaluate PR/MR stack readiness with `relman_evaluate_stack`, record independent verification via `relman_record_verdict` (`verifier != author`), and generate a `/ketchup` sign-off briefing via `relman_ketchup_briefing`.
