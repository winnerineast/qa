# QA Full-Suite Governance & Cross-Engine Routing

Follow these binding rules whenever both `testagent` (Lab) and `relman` (Control Plane) are active:

## Cross-Engine Routing Table (Zero Overlap)

| Task / Question | Use This Engine | Never Use |
|---|---|---|
| Isolate repo in a sandbox, run tests, drive Playwright UI, capture `FeatureMap`, or run `T0`/`T1` visual UX check | `testagent` (`testagent_plan_check`, `testagent_check`) | `relman` |
| Analyze polyglot whole-repo architecture entropy, `FR-DP` matrix, or verify module deletions (`verify_refactor`) | `testagent` (`testagent_arch_map`, `testagent_arch_plan`, `testagent_verify_refactor`) | `relman` |
| Validate or A/B compare RAG/ML benchmarks (`Soft-HURT`, McNemar, leakage screen) | `testagent` (`testagent_bench_validate`, `testagent_bench_run`, `testagent_bench_compare`) | `relman` |
| Redact sensitive code via `T2/T3` privacy tiers (`TokenVault` + `EgressGuard`) | `testagent` | `relman` |
| Run 7-layer diff review (`deslop`, `comment-sicko`, `interrogate`, `blast-radius`, `bot-triage`, `audit-trail`) | `relman` (`relman_run_review`) | `testagent` |
| Run formal verification (statechart BFS, TLA+/TLC, Lean 4, formal code review), PR/MR stack gates, ANDON, `/ketchup`, SGTS CAB bundles, or Poteto/SIM evolution | `relman` (`relman_formal_check`, `relman_evaluate_stack`, `relman_ketchup_briefing`, `relman_export_bundle`, `relman_correct_mine`) | `testagent` |

## Shared Invariants
1. **Zero-Write Lab + Independent Control Plane**: Never ask `testagent` to edit a target repo directly; never let an author self-approve or countersign changes in `relman` (SoD).
2. **Global Andon & ProdPolicyLock**: Check `relman_status` before shipping or high-risk actions, and never bypass `ProdPolicyLock` on protected/prod branches.
3. **English-Only Repo Artifacts**: Keep all code, docs, comments, schemas, and commit messages strictly English-only (UTF-8 without BOM).
