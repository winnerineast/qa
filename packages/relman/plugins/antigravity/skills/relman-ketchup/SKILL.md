---
name: relman-ketchup
description: >-
  Use this skill when generating a visuals-first /ketchup human sign-off briefing
  summarizing stack topology, contiguous verified runs, proof links, pending
  decisions, and explicit risks before production release approval.
---

# Generate /ketchup Human Sign-Off Briefing

Produce a concise, proof-backed release briefing for human sign-off under `supervised` trust mode or `ProdPolicyLock` using `relman_ketchup_briefing` or `relman ketchup`.

## Steps

1. Call `relman_status` to verify global Andon status and `effectiveTrust` for the target branch and environment.
2. Call `relman_ketchup_briefing` with `repo` (and optional `numbers`, `additionalProofLinks`, `env`, `requiredCfLevel`) to build the `KetchupBriefing`:
   - `executiveSummary`: plain-language stack readiness and contiguous verified prefix summary.
   - `mermaidFlow`: Mermaid `flowchart TD` stack DAG highlighting verified CRs, blockers, and the verification ceiling (`ceilingCrNumber`).
   - `pendingDecisions`: per-CR recommendations, concrete evidence items, and explicit residual risks.
   - `proofLinks` and `markdown`: ready-to-review Markdown report plus `dashboardUrl` link to the Proof Gallery.
3. Present the briefing to the human operator before calling `relman_ship_stack` (which remains dry-run on `prod` and protected branches under `ProdPolicyLock`).
4. After human sign-off and release qualification, export a tamper-evident CAB/IM8 audit bundle via `relman_export_bundle`.

## Guardrails

- Never omit explicit risk callouts, unverified ceiling CRs, or SoD/approval gaps from the briefing.
- Generating `/ketchup` is strictly read-only and never merges or mutates repository branches.
