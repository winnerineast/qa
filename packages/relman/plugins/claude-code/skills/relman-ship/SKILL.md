---
name: relman-ship
description: >-
  Use this skill when qualifying a CR stack for bottom-up landing under contiguous
  verified run ceiling rules, checking ProdPolicyLock, recording gate countersignatures,
  or updating the ReleaseManager trust mode.
---

# Qualify Stack Shipping and Governance Gates

Apply deterministic contiguous-run ceiling rules, Gov Policy Lock, and anti-gate-loosening countersignatures before shipping.

## Steps

1. Call `relman_status` with `targetBranch` and `env` to check Andon status and `effectiveTrust` under `ProdPolicyLock`.
2. Call `relman_evaluate_stack` for the target repository to inspect `verifiedRunIds`, `ceilingCrNumber`, `pendingCrNumber`, and any `blocker`.
   - Only the contiguous verified run from the stack base up to `ceilingCrNumber` qualifies for bottom-up landing.
   - Any CR above an unverified or blocked gap (`pendingCrNumber`) must wait.
3. If an explicit quality or performance threshold must be relaxed:
   - Require empirical proof from an independent verifier (`verifierProof`) and a written `justification`.
   - Record the countersignature via `relman_record_countersign`, ensuring `countersignedBy` differs from `requestedBy` (SoD enforced).
4. If updating autonomy via `relman_set_trust_mode` (`manual`, `supervised`, `auto`), supply `actor`, `reason`, and `targetBranch`, and confirm `effectiveTrust` reflects `ProdPolicyLock` caps (`supervised` max on `prod` or protected branches).
5. Review recent audit entries with `relman_list_decisions` and present the `dashboardUrl` link for human sign-off.

## Guardrails

- Never bypass `ProdPolicyLock` or disable required `CF_LEVEL` / Oobee checks.
- Never self-approve or self-countersign gate relaxations.
