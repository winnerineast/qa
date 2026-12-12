# TestAgent Plugin Governance Rules

- Always keep TestAgent target-isolated: never ask TestAgent to edit target repositories directly; use your own workspace or worktree for code changes and invoke TestAgent only for read-only audits and sandbox verification.
- Respect the 4-tier sovereignty ladder (`T0_LOCAL` -> `T3_PUBLIC`) defined in `models.toml` and `PermissionMatrix`; never bypass `EgressGuard` or export raw secrets/PII.
- When `<repo>/testagent.arch.toml` exists, preserve `max_cycles`, layer boundaries, `entropy_budget_delta`, and Axiomatic `[[functional_requirements]]` lower-triangular constraints (`fr_coupled == 0`, `fr_upper_triangle == 0`) on every change.
- After deleting or consolidating legacy modules, run `testagent_verify_refactor` (or `testagent arch verify-refactor --expect-deleted ...`) to confirm zero residual callers, non-regressing entropy, and `fr_ok` before claiming done.
- **Cross-Engine Routing (When `relman` Is Installed):** Route diff-scoped PR code review, formal verification (TLA+/Lean 4), Forge PR/MR stack gates, ANDON, `/ketchup` sign-offs, and CAB audit bundles to `relman`; keep `testagent` focused on read-only sandbox testing, UI Feature Maps, polyglot `FR-DP`, Benchmark Factory, and 4-tier privacy.
