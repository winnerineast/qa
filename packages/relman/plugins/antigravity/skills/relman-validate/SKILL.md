---
name: relman-validate
description: >-
  Use this skill when executing ReleaseManager's 8-layer application validation
  gates including HTTP security/RBAC probes, Oobee WCAG accessibility checks,
  7-question scientific benchmark vetting, and sealed-baseline PNG visual parity.
---

# 8-Layer Application Validation

Prove runtime application behavior empirically with `relman_validate_app` or `relman validate` before recording an independent verification verdict.

## Steps

1. Confirm Segregation of Duties (SoD): an independent non-author verifier must execute live validation.
2. Call `relman_validate_app` (or `relman validate`) with the applicable proof legs:
   - **HTTP Compliance (`targetUrl` / `httpProbes`)**: checks security headers (`Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`), unauthenticated RBAC 401/403 enforcement, and response-body secret hygiene.
   - **Oobee WCAG Accessibility (`oobeeJson`, `maxModerate`)**: requires zero `mustFix` and zero `critical` accessibility violations (and `moderate <= maxModerate`).
   - **7-Question Scientific Benchmark (`benchmark`)**: requires profiler-named limiter, production parity, physical arithmetic check, zero errors, `>= 5` alternating A/B runs, end-to-end user impact, and timed-region proof; returns `inconclusive` if any question fails.
   - **Pixel-Exact Visual Parity (`baselinePath`, `candidatePath`, `baselineSha256`, `diffOutPath`)**: verifies baseline integrity against tampering and enforces 0 diff pixels across matching dimensions.
3. Inspect the returned `ValidationReport` (`overallVerdict`, `overallLevel`, and individual `probes`).
4. If validation passes, record the independent verdict via `relman_record_verdict` referencing local evidence file paths; if blocked by environment or missing dependencies, record `verifier-blocked` honestly.

## Guardrails

- Never treat "it compiles" or mocked unit tests as live UI, Oobee, or benchmark proof.
- Never tamper with sealed visual baseline PNGs or bypass failed 7-question benchmark checks.
