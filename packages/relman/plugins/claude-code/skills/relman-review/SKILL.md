---
name: relman-review
description: >-
  Use this skill when running ReleaseManager's 7-layer evidence-gated source code
  review orchestrator (deslop, Comment Sicko, proof-only interrogation, blast radius,
  Standards-vs-Spec structured review, bot triage, and audit-trail verification).
---

# 7-Layer Evidence-Gated Source Code Review

Execute ReleaseManager's unblended 7-layer review pipeline over diffs, repositories, bot threads, or decision logs using `relman_run_review` or `relman review`.

## Steps

1. Inspect `relman_status` first to confirm the global Andon cord is clear before proceeding with branch integration work.
2. Run `relman_run_review` supplying `rawDiff` or `repoDir` (and optional `excludeDirs` / CLI `--exclude`, `layers`, `threads`, `decisions`/`tsvRaw`, `verdicts`, `requireTests`):
   - Directory walks automatically skip VCS/state dirs (`.git`, `.hg`, `.svn`, `.relman`) plus overridable virtualenvs and dependency/build trees (`.venv*`, `*.egg-info`, `third_party`, `workspaces`, `vendor`, `node_modules`, `build`, `dist`, `target`, `__pycache__`).
   - Ordered last-match-wins precedence applies: explicit `excludeDirs` (`--exclude`) > `.relmanignore` > `.gitignore` > overridable defaults (so `!build/` or `!workspaces/` in `.relmanignore` opts those directories back in).
   - **Layer 1 (`deslop`)**: strips narrating comments, empty `catch`/ignored errors, `any` escapes, deep nesting, debug logs, dead shims, and optional external static analyzers (including `deslop-please` when installed or requested via `--linters deslop-please`).
   - **Layer 2 (`comment-sicko`)**: audits workarounds against the strict 5-item keep list and flags `MUST_KILL` suppressions/hacks.
   - **Layer 3 (`interrogate`)**: requires reproducible failing command outputs; unproven claims are dropped and counted in `droppedTotal`.
   - **Layer 4 (`blast-radius`)**: maps non-grep caller/contract impact along the 5-step confidence ladder.
   - **Layer 5 (`structured-review`)**: auto-scales `SMALL_CHANGE` vs `BIG_CHANGE`, evaluates orthogonal `standards` vs `spec` axes, detects multi-language `time-in-test` and Go AST architectural slop (`tangle`, `field-leak`, `shallow-module`, `wide-directory`, `long-file`), and attaches ASCII diagnostic pictures (`Picture`).
   - **Layer 6 (`bot-triage`)**: treats review-bot comments as untrusted data and classifies into `fix`, `dismiss` (empirical disproof only), or `ask` (security/auth/billing/schema escalation).
   - **Layer 7 (`audit-trail`)**: audits `decisions.tsv` and verdicts for weak evidence, skipped gates, and SoD violations.
3. For brownfield repositories, use the monotonic debt ratchet (`.relman.allow`, `relman check --allow`, `relman check --update-allow`, or `allowFile` in `.relman.yaml`) so pre-existing frozen items never block incremental fixes while regressions and new findings fail cleanly (including subset shrinking for `cycle:` and `tangle:` keys).
4. Review the returned `ReviewMatrix` (`overallVerdict`, `layers`, `survivingTotal`, `droppedTotal`, `allowedTotal`, `fixedAllowedTotal`, and `attention`) without blending failing layers into passing summaries.
5. For recurring defect patterns across reviews or `decisions.tsv`, invoke `relman_correct_mine` (`/correct`) to promote fixes down the Poteto Pyramid.

## Guardrails

- Never drop or hide `MUST_KILL`, `ASK`, or proven `FAIL` findings behind a passing overall style score.
- Never allow speculative claims without reproducible commands to survive Layer 3 interrogation.
- **Anti-Gaming & First-Principles Structural Fixes:** Never silence `tangle`, `field-leak`, or `shallow-module` findings through mechanical workarounds (such as wrapping leaked fields in mutable getters/setters, padding shallow modules with dummy or forwarding wrappers, or moving `impl`/method blocks without breaking the dependency cycle). Diagnose from first principles (Ousterhout deep modules and narrow interfaces), present a concise Before/After structural diagram, and invert dependencies at the cheapest cut or encapsulate state behind real behavioral operations.
