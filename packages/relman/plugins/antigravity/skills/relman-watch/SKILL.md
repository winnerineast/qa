---
name: relman-watch
description: >-
  Use this skill when inspecting open pull requests or merge requests, classifying
  tier-major merge blockers, checking SHIP-HATS CF_LEVEL pipeline compliance, or
  evaluating stack readiness without authorizing merges.
---

# Watch Change Requests and Stacks

Monitor change requests deterministically via ReleaseManager MCP tools without flooding the context window.

## Steps

1. Call `relman_status` to check whether the global Andon cord is active and confirm the current and effective trust mode.
2. Evaluate target work:
   - Single PR/MR: call `relman_evaluate_cr` with `repo` (`forge`, `host`, `namespace`, `name`), `number`, and optional policy overrides (`env`, `requiredCfLevel`, `allowDraft`, `requireIndependentVerifier`).
   - Stack or repository queue: call `relman_evaluate_stack` with `repo` and optional `numbers` (omit `numbers` to scan all open CRs).
3. Read the returned `status`, `exitCode`, `blocker`, `checks` counts, and `unresolvedThreadCount` in tier-major precedence:
   - `merge_conflicts` (exit `2`)
   - `review_threads` (exit `3`)
   - `failing_checks` / `cf_compliance_gap` (exit `4`)
   - `merge_gate` (exit `6`)
   - `status_query` (exit `7`)
   - `andon_active` (exit `8`)
   - `READY` / `COMPLETE` (exit `0`)
4. Share the compact summary and `dashboardUrl` link (if present) so the engineer can inspect details in the Web Dashboard.

## Guardrails

- Watching is strictly read-only: never force-push, rebase behind the owner's back, or authorize merging from a watch workflow.
- Never dump raw CI logs, HAR files, or full diffs into MCP responses or summaries.
