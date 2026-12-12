---
name: relman-verify
description: >-
  Use this skill when executing independent verification on a change request,
  checking git patch-id validity across rebases, and recording structured
  verification verdicts via relman_record_verdict.
---

# Independent Verification and Verdict Recording

Verify what the change actually does in an isolated workspace and record an evidence-gated verdict.

## Steps

1. Confirm Segregation of Duties (SoD): ensure `verifierActor` is strictly distinct from the CR's `authorActor`. Self-verification is rejected by ReleaseManager.
2. Check current CR status with `relman_evaluate_cr` to obtain `headSha`, `patchId`, and whether a prior `git patch-id` verdict already survives a clean rebase.
3. Run behavioral verification against the target change (live UI checks, Oobee accessibility scans, unit/integration tests, or build/type checks) and capture proof artifacts on local disk (`evidencePaths`).
4. Select the honest `VerificationLevel`:
   - `live-ui-verified`: end-to-end live application behavior verified with proof.
   - `unit-test-verified`: automated behavioral/unit tests verified.
   - `type-check-only`: static/type compilation only (blocks merge when full verification is required).
   - `verifier-blocked`: environment, dependency, or infra failure prevented verification (blocks merge; never disguise as pass).
   - `verifier-failed`: reproduced behavioral regression or broken requirement (blocks merge).
5. Call `relman_record_verdict` with `repo`, `crNumber`, `headSha`, `patchId`, `level`, `verifierActor`, optional `verifierModel`, `authorActor`, `summary`, and `evidencePaths`.
6. Verify the stored verdict with `relman_evaluate_cr` and inspect `relman_list_decisions` or `dashboardUrl`.

## Guardrails

- Never record a passing verdict when environment blockers occur; report `verifier-blocked`.
- Keep large logs, screenshots, and HAR files on disk and pass only file paths in `evidencePaths`.
