# ReleaseManager v2.0 Plugin for Claude Code

The **ReleaseManager (`relman`)** Claude Code plugin integrates the 23-tool MCP server and completion interlock hooks for deterministic PR/MR release policy gates, 7-layer source review, 8-layer application validation, contiguous stack shipping, `/ketchup` sign-off briefings, formal statechart verification, governed harness evolution (`/correct`, SIM, Soft-HURT, Dream Replay), and CAB/IM8 compliance bundles directly into Claude Code sessions.

## Included Components

- **`.claude-plugin/plugin.json`**: Claude Code plugin manifest (`name: "relman"`, `version: "2.0.0"`).
- **`.mcp.json`**: Registers the `relman` stdio MCP server (`relman mcp --transport stdio`).
- **`hooks/hooks.json`**: Registers `SessionStart`, `PreToolUse`, `PostToolUse`, and `Stop` interlock hooks (`relman hook ... --host claude-code`).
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

Install from the QA marketplace:

```bash
/plugin install relman --marketplace ling-li2/QA
```

Or install the `relman` binary onto your `PATH` (and run `relman install --host claude-code` once built):

```bash
go build -o relman ./cmd/relman
```

## MCP Tools Exposed (23 Tools)

- `relman_status`, `relman_evaluate_cr`, `relman_evaluate_stack`, `relman_record_verdict`
- `relman_andon_raise`, `relman_andon_clear`, `relman_set_trust_mode`, `relman_record_countersign`, `relman_list_decisions`
- `relman_run_review` (7-layer review), `relman_validate_app` (8-layer validation), `relman_ship_stack` (`ProdPolicyLock`-enforced shipper)
- `relman_ketchup_briefing` (`/ketchup`), `relman_export_bundle` (CAB/IM8 bundle), `relman_formal_check` (statechart + TLA+), `relman_correct_mine` (`/correct` miner)
- `relman_formal_run_start`, `relman_formal_status`, `relman_formal_decide` (text-only formal review run; reviewer identity is self-declared)
- `relman_sim_query`, `relman_sim_record`, `relman_evolve_gate`, `relman_dream_replay` (governed harness evolution kernel)

## Governance Invariants

- **Segregation of Duties (SoD):** Authors cannot verify, approve, or countersign their own changes.
- **Global Andon Cord & Gov Policy Lock:** Active Andon blocks halt downstream work; `ProdPolicyLock` keeps `relman_ship_stack` in dry-run or `supervised` mode on `prod` and protected branches.
- **Context Window Protection & Secret Hygiene:** Raw logs, HAR files, traces, and credentials never enter MCP payloads or audit trails.
