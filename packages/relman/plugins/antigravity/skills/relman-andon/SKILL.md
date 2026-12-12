---
name: relman-andon
description: >-
  Use this skill when systemic failures such as broken trunk, failing shared
  pipelines, invalid acceptance criteria, or compliance breaches require raising
  or clearing the global ReleaseManager Andon stop-the-line cord.
---

# Global Andon Cord Management

Stop the line immediately when systemic failures invalidate downstream builds or releases, and clear only after verified remediation.

## Steps

1. Call `relman_status` and `relman_list_decisions` to inspect whether an Andon block is already active and review recent audit rows.
2. To stop the line on a systemic failure:
   - Call `relman_andon_raise` with a clear `reason`, `raisedBy`, and optional `agentId`.
   - Confirm `active: true` and share the `dashboardUrl` deep link.
   - Halt all downstream builds, merges, and new agent spawns while the Andon block is active.
3. After root-cause remediation is verified:
   - Call `relman_andon_clear` with `actor` and `reason`.
   - Confirm `active: false` via `relman_status` and verify the audit trail entry via `relman_list_decisions`.

## Guardrails

- Never silently bypass an active Andon block or clear it without verifying the underlying trunk or infrastructure recovery.
- Never include secret tokens or credentials in `reason` or audit text.
