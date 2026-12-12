---
name: relman-formal
description: >-
  Use this skill when running ReleaseManager's explicit-state formal statechart
  model checker with falsifiability verification, Mermaid stateDiagram-v2 rendering,
  TLA+ module generation, and counterexample replay for release-stack, andon-retry,
  or gitops-promotion.
---

# Formal Statechart Verification (/statechart)

Verify concurrency, Andon cord, retry backoff, and GitOps promotion safety invariants via `relman_formal_check` or `relman formal`.

## Steps

1. Select the target state machine (`release-stack`, `andon-retry`, or `gitops-promotion`) and optionally supply `syncCommitSha` to track specification-to-code sync drift.
2. Call `relman_formal_check` (with `includeMermaid: true`, `includeTla: true`, and optional `replayCounterexample: true` for `release-stack`):
   - `release-stack`: verifies `AndonHaltsMerge`, `NoAuthorSelfMerge`, `ProdNeverAutoMerges`, `CeilingNeverSkipped`, and `NoMergeWithConflictOrThread`.
   - `andon-retry`: verifies `RetryRespectsMaxFailures`, `AndonHaltsRetry`, `BackoffBounded`, and `MaxFailuresRaisesAndon`.
   - `gitops-promotion`: verifies `NoManifestBeforeAppMerge`, `NoLiveWithoutArgoSync`, `AndonHaltsPromotion`, and `ProdRequiresApproval`.
3. Confirm both `verdict == "PASS"` (all reachable states uphold every invariant) AND `falsifiabilityOk == true` (the injected faulty variant produces a shortest `counterexample` highlighting `violatedInvariant` in `mermaidDiagram`).
4. Inspect `mermaidDiagram` (`stateDiagram-v2`) and `tlaSpec` (`MODULE ...`), and replay `release-stack` counterexamples against the live deterministic policy engine when validating safety boundaries.

## Guardrails

- Never accept a formal verification pass if `falsifiabilityOk` is `false`.
- Always update `syncCommitSha` whenever state machine logic changes in Go code so model drift is detectable.
