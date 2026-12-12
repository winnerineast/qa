# ReleaseManager v2.0 Plugin for Antigravity

The **ReleaseManager (`relman`)** Antigravity plugin connects agent sessions directly to the 23-tool `relman` MCP server, lifecycle interlock hooks, governance rules, and release workflows.

## Included Components

- **`plugin.json`**: Antigravity plugin manifest (`name: "relman"`, `displayName: "ReleaseManager"`, `version: "2.0.0"`).
- **`assets/logo.svg`**: High-contrast 128x128 SVG icon.
- **`mcp_config.json`**: Registers the `relman` stdio MCP server (`relman mcp --transport stdio`).
- **`hooks.json`**: Registers `relman-andon-guard` for `SessionStart`, `PreToolUse`, `PostToolUse`, and `Stop` completion interlock.
- **`rules/AGENTS.md`**: Always-on governance rules enforcing Segregation of Duties (SoD), global Andon cord compliance, `ProdPolicyLock` non-bypassability, 7-layer review, 8-layer validation, `CF_LEVEL`/Oobee gate integrity, IM8 secret hygiene, and English-only repository artifacts.
- **`skills/`**:
  - `relman-watch`: Inspect PR/MR blockers and stack readiness.
  - `relman-verify`: Run independent verification and record structured verdicts.
  - `relman-ship`: Evaluate contiguous verified runs, `ProdPolicyLock`, trust mode, and countersignatures.
  - `relman-andon`: Raise, inspect, and clear the global Andon stop-the-line cord.
  - `relman-review`: Run the 7-layer evidence-gated source code review orchestrator.
  - `relman-validate`: Execute 8-layer application validation (HTTP compliance, Oobee WCAG, 7-question benchmarks, and visual parity).
  - `relman-ketchup`: Generate visuals-first `/ketchup` human sign-off briefings.
  - `relman-formal`: Run formal statechart verification with falsifiability, Mermaid `stateDiagram-v2`, and TLA+ export.
  - `relman-formal-review`: Drive a text-only formal code review run step by step, with the person's own answer for each decision.

## Prerequisites

Install the `relman` binary onto your `PATH` (or run `relman install --host antigravity` once built):

```bash
go build -o relman ./cmd/relman
```

## MCP Tools Exposed (23 Tools)

- `relman_status`
- `relman_evaluate_cr`
- `relman_evaluate_stack`
- `relman_record_verdict`
- `relman_andon_raise`
- `relman_andon_clear`
- `relman_set_trust_mode`
- `relman_record_countersign`
- `relman_list_decisions`
- `relman_run_review`
- `relman_validate_app`
- `relman_ship_stack`
- `relman_ketchup_briefing`
- `relman_export_bundle`
- `relman_formal_check`
- `relman_correct_mine`
- `relman_formal_run_start`
- `relman_formal_status`
- `relman_formal_decide`
- `relman_sim_query`
- `relman_sim_record`
- `relman_evolve_gate`
- `relman_dream_replay`

All MCP responses return compact, context-window-safe JSON summaries and `dashboardUrl` deep links when the local Web Dashboard is running.
