# TestAgent Architecture Specification (`v1.2`–`v1.4` Implemented)

> Standalone Python 3.13 proactive testing, UI/UX verification, architecture-entropy governance, and benchmark evaluation harness built around standard interchange protocols, zero-write target isolation, a 4-tier sovereignty ladder, and fail-closed verification gates.

---

## 1. System Vision, Binding Invariants, and Implementation Status

TestAgent exists to close the gap between high-throughput code generation (human or AI-assisted) and high-confidence software verification. Rather than inventing custom linters, mutating target repositories, or trusting unverified LLM opinions, TestAgent orchestrates deterministic executable oracles alongside privacy-guarded model critiques inside ephemeral sandboxes.

### Five Non-Negotiable Binding Invariants

1. **Zero-Write Target Isolation**: Target repositories are inspected strictly read-only (`git` read commands, throwaway `ExecSandbox` clones, `.git`-less `ModelWorkspace`). Triage profiles, SQLite stores, baselines, diffs, reports, and standing rules live exclusively under `TESTAGENT_HOME` (default `%LOCALAPPDATA%/testagent`).
2. **4-Tier Sovereignty Ladder (`T0_LOCAL` → `T3_PUBLIC`)**: Enforced by `PermissionMatrix`, `TokenVault` pseudonymization, and pre-egress fail-closed verification in `EgressAuditor` (`EgressGuard`). Screenshots are strictly denied at `T2_ENTERPRISE` and `T3_PUBLIC`; `T2` restricts NER/URL detectors on raw code files while keeping high-precision secret/PII scanners global.
3. **Fail-Closed Everywhere (No Shims, No Silent Fallbacks)**: Unknown config keys raise (`extra="forbid"`); schema or recipe major-version mismatches raise explicitly; missing executables, grammars, or filters emit explicit statuses (`tool_unavailable`, `skipped_by_policy`, `denied_no_filter`, `denied_by_sovereignty_tier`, `escalated_budget_exhausted`, `insufficient_history`) instead of quiet downgrades.
4. **Executable Proof Before Promotion & MC-19 Ceiling**: Model hypotheses require cross-family corroboration or deterministic reproduction (unit repro script, Playwright replay, `ArchMap` edge/cycle proof, or benchmark gate) before reaching `status="proven"`. Failover runs strictly at `<= failed_tier` with zero silent tier climbing.
5. **Zero-Content Storage & Telemetry**: `FindingsStore`, `receipts`, `egress_ledger`, benchmark result rows, ledgers, and comprehension briefs record hashes, typed enums, counts, timings, sanitized `case_id`s, and paths—never raw source code, prompts, model responses, gold answers, or secrets.

### Capability Status Matrix

| Area | Capabilities | Status |
|---|---|---|
| **Core & Protocols (`FR1`, `FR2`)** | `SARIF 2.1.0`, compiler diagnostics, `JUnit XML`, `go test -json`, `LanguageSpec` (Python/JS/TS/Go/Java/Rust), `ExecSandbox`, Windows `rmtree_safe` backoff | **Implemented (`v0.3`–`v1.2`)** |
| **Privacy & Gateway (`FR2`)** | `T0_LOCAL`–`T3_PUBLIC` `PermissionMatrix`, Tree-sitter + Presidio + Secret/Wordlist filters, `TokenVault`, `EgressGuard`, `TieredRouter`, `BudgetTracker` | **Implemented (`v0.3`–`v1.2`)** |
| **UI/UX Feature Map (`FR4`, `FR5`)** | `SandboxAppServer`, loopback fence, `FeatureMap` + shortest precondition replay, Streamlit/Gradio & nested Python UI auto-detection, `SyntheticTestDataFactory`, `UiSmokeProbe` (crash, layout, WCAG, Shadow DOM, RBAC, chaos `503`, CLS, visual diff, API/security headers), `UiUserSimProbe` + replay `FixLoop`, `UiVisionProbe` | **Implemented (`v0.4`–`v1.4`)** |
| **Architecture & `FR–DP` (`FR3`, `FR5`)** | Polyglot `ArchMap` (Tarjan SCC, AST duplicates, SSOT drift, git co-change, shallow/god/dead modules), `_DEFAULT_ARCH_EXCLUDES`, HTML `<script src>` entrypoints, `testagent.arch.toml`, Axiomatic `FR–DP` lower-triangular matrix, `ArchAdvisorProbe`, `verify_refactor_in_sandbox` | **Implemented (`v0.9`–`v1.1`)** |
| **Benchmark Factory (`FR2`, `FR6`, `FR7`)** | `bench/*.bench.toml`, structural discovery/draft (`bench init --confirm`), recipes (`retrieval.recall_at_k@1`, `classification.accuracy@1`, `qa.grounded@1`), preflight gates (`scorer_selftest`, `gold_sensitivity_mode`), CSV/JSONL + `--arm` + adapter `telemetry`, McNemar + paired bootstrap, `bench compare`, 3 MCP tools | **Implemented (`v1.2`)** |
| **Packaging, MCP & Plugins (`FR6`, `FR7`)** | PEP 517 (`testagent` CLI), `testagent/data/` SSOT, `testagent check`, 17 MCP tools + 2 prompts (`v1.3` added 3 tools), HTML/MD/SARIF reports, GitHub/GitLab CI templates, Antigravity & Claude Code plugins | **Implemented (`v0.8`–`v1.3`)** |
| **Adaptive Triage & Cognitive Harness (`v1.3`)** | **P0**: Unified `RepoProfiler` + `testagent plan` / `testagent_plan_check` Triage Card UX, `PolicyRouter`, zero-content Dead-End & Invariants Ledgers (`schema v4`) · **P1**: `Human Comprehension Brief` (`testagent brief` / `testagent_comprehension_brief`) · **P2**: On-demand `Side-by-Side Adversarial Verifier` · **P3**: Read-only Cross-Run `Process Advisor` (`testagent advisor` / `testagent_process_advisor`) | **Implemented (`v1.3`)** |
| **Stabilized Non-Regressive Harness (`v1.4`)** | **v1.4-A**: `bench compare` 4-quadrant Directional Regret (`Priority = Δ_hurt + Δ_gap`), `Soft-HURT` / `strict_non_regression` promotion gate (`--gate-mode none` default), noise band `δ`, `L2` token/latency cost budget gate, deterministic 0-LLM `GATE_LEAKAGE_SCREEN` (`FR2`) · **v1.4-B**: `StandingVerificationRule` `[iff <scope>]` predicates (max 1 narrowing revision before retirement) + zero-LLM `testagent advisor replay` offline historical replay simulator gating `advisor approve` (explicit `--force-override` audited escape) (`FR6`/`FR7`) · **v1.4-C**: `SCHEMA_VERSION = 5` zero-content `causal_memory_entries` + `runs.run_context_json`, predicted-vs-observed deltas, cross-model/cross-bench provenance drift warnings (`FR2`/`FR6`) · **v1.4-D**: `FixLoop` & `Comprehension Brief` Directional Regret queue + `FixLoop` `L0`-annealed edit-surface cap (`escalated_budget_exhausted`) (`FR6`/`FR7`) | **Implemented (`v1.4-A`–`D`)** |

---

## 2. Layered Architecture and Axiomatic `FR–DP` Matrix

TestAgent enforces its own architecture through [testagent.arch.toml](testagent.arch.toml) (`max_cycles = 0`, `entropy_budget_delta = 0`, `fr_transitive = true`, `fr_enforce_declared_order = true`). Every module maps to a strict 7-layer DAG and lower-triangular Functional Requirement (`FR1`–`FR7`) to Design Parameter (`DP`) hierarchy:higher layers may import lower layers, never the reverse.

```mermaid
flowchart LR
    FR7["FR7 cli (smart, commands/*, install, triggers)"] --> FR6["FR6 feedback (report, html_report, sarif, fix_loop, ci, mcp_server, P1 comprehension*, P3 process_advisor*)"]
    FR6 --> FR5["FR5 probes (static_lint, test_suite, guardrails, llm_review, test_gap, ui_*, arch_*, P2 adversarial_compare*)"]
    FR5 --> FR4["FR4 ui (server, browser, snapshot, feature_map, test_data, replay)"]
    FR5 --> FR3["FR3 arch (analyzer, rules, fr_matrix, verifier)"]
    FR4 --> FR2["FR2 infra (protocols, languages, privacy, sandbox, store/+ledger*, gateway, targets/+triage*, bench, config, repo_reader)"]
    FR3 --> FR2
    FR2 --> FR1["FR1 core (contracts, paths, jsonparse)"]
```
*Modules marked `*` were added in `v1.3` and slot directly into the existing layers with zero DAG or `FR–DP` boundary changes.*

| Layer | `FR` | Canonical Modules (`v0.3`–`v1.3` Implemented) | Forbidden Imports |
|---|---|---|---|
| `core` | `FR1` | `testagent/contracts.py`, `testagent/paths.py`, `testagent/jsonparse.py` | All layers |
| `infra` | `FR2` | `languages/`, `protocols/`, `privacy/`, `sandbox/`, `store/{__init__,db,ledger}.py`, `gateway/`, `evidence/`, `targets/{base,generic,ontologyagent,triage}.py`, `bench/{spec,discover,plan,draft,gates,adapters,runner,stats,compare,report,recipes/*}.py`, `repo_reader.py`, `config.py` | `arch`, `ui`, `probes`, `feedback`, `cli` |
| `arch` | `FR3` | `testagent/arch/{__init__,analyzer,rules,fr_matrix,verifier}.py` | `ui`, `probes`, `feedback`, `cli` |
| `ui` | `FR4` | `testagent/ui/{__init__,server,browser,snapshot,feature_map,test_data,replay}.py` | `arch`, `probes`, `feedback`, `cli` |
| `probes` | `FR5` | `testagent/probes/{__init__,base,static_lint,test_suite,guardrails,claim_verifier,llm_review,test_gap,agent_explorer,ui_smoke,ui_user_sim,ui_vision,arch_audit,arch_advisor,adversarial_compare}.py` | `feedback`, `cli` |
| `feedback` | `FR6` | `testagent/feedback/{__init__,report,html_report,sarif_export,fix_loop,brief_patch,comprehension,process_advisor,ci_templates,mcp_server}.py` | `cli` |
| `cli` | `FR7` | `testagent/cli.py`, `testagent/commands/{__init__,setup_and_matrix,execution,arch_and_ui,ops,bench}.py`, `testagent/smart.py` (hosts `PolicyRouter`), `testagent/install.py`, `testagent/triggers/` | None (`check_runner` & `plan_runner` injected into `McpServer` via dependency inversion) |

---

## 3. End-to-End Verification Lifecycle and Step-1 Project Triage UX

Rather than maintaining separate entry heuristics across `init`, `check`, `arch init-rules`, and `bench init`, TestAgent organizes verification into a single 4-stage lifecycle starting with **Step-1 Project Intake Triage**:

```mermaid
flowchart LR
    S1["Step 1: Intake & Triage\n(RepoProfiler -> Rigor x Traits -> Triage Card -> Confirm)"]
    --> S2["Step 2: Profile-Matched Fast Lane\n(Trait-matched deterministic probes + P0 zero-content ledgers)"]
    --> S3["Step 3: Event-Driven Escalation\n(PolicyRouter wakes verify_refactor / P2 Side-by-Side on risk triggers)"]
    --> S4["Step 4: Comprehension & Learning\n(P1 1-page Brief + finding triage/rebaseline + P3 Process Advisor)"]
```

### 3.1 Why Blanket Activation Fails (`v1.3` Design Principle)

Turning on every heavy oracle, adversarial LLM pass, and strict invariant ledger unconditionally across every repository fails in four ways:
1. **Alert fatigue and signal-to-noise collapse**: Exploratory scripts and small prototypes get buried under cross-layer and governance warnings.
2. **Inner-loop latency explosion**: Multi-model adversarial review destroys fast edit–verify developer feedback loops.
3. **Ledger drift under mutable specifications**: Unlike immutable mathematical axioms (Cogentic, §2.3), software behavior evolves intentionally; unguarded invariant caches block legitimate product changes.
4. **Risk-structure mismatch**: A RAG endpoint fails via grounding/citation regressions (`qa.grounded@1`), a web app fails via RBAC/DOM regressions (`FR4`), and a structural refactor fails via dependency cycles or dangling callers (`FR3`).

### 3.2 Orthogonal 2-Axis Triage Model (`testagent/targets/triage.py`, `FR2`) `[Implemented: v1.3 P0]`

To support hybrid repositories cleanly without creating combinatorial project archetypes, Step-1 Triage separates **verification rigor** from **detected capability traits**:

1. **Axis 1 — Rigor Level (`rigor`: select 1)**: Controls strictness, ledger activation, brief requirements, and escalation budgets:
   - **`prototype`**: Vibe-coded prototypes, small scripts, single-module tools. Fast deterministic lane only; `FR–DP` strict failure, `Dead-End`/`Invariants` ledgers, comprehension briefs, and adversarial escalation are OFF by default.
   - **`production`**: Long-lived web backends, libraries, and production AI services. Activates P0 `Dead-End` + scoped `Verified Invariants` ledgers, P1 `Human Comprehension Brief` on non-trivial diffs, and bounded Stage-2 escalation on repeated failures or regressions.
   - **`high_risk`**: Cross-layer refactors, core module deletions, or hard-bug investigations (`--rigor high_risk` or structural cross-layer/deletion trigger). Forces `verify_refactor`, mandatory P1 Comprehension Brief, and expanded P2 `Side-by-Side Adversarial Verifier` budget.

2. **Axis 2 — Additive Capability Traits (`traits`: multi-select, additive)**: Controls which deterministic probe suites attach:

| Trait | Structural Detection Signals (0 LLM tokens) | Attached Verification Probes |
|---|---|---|
| `+code` | Source files in supported `LanguageSpec` extensions (`.py`, `.js`, `.ts`, `.go`, `.rs`, `.java`) | `static_lint` (SARIF/diagnostics) + `test_suite` (JUnit/`go test -json`) + `guardrails` |
| `+ui` | Web manifests (`vite.config.*`, `next.config.*`), templates, HTTP server entrypoints, `[ui]` config | `FeatureMap`, `ui_smoke`, optional `ui_user_sim` / `ui_vision` |
| `+rbac` | Auth handlers, `/login` routes, `[ui.auth_roles]`, RBAC/permission modules | Anonymous protected-route probe (`ui_rbac_bypass`), authenticated `StorageState` audit |
| `+arch_fr` | `testagent.arch.toml` present, OR `source_files >= 12`, OR `>= 3` top-level source packages | `ArchMap`, `arch_audit`, `FR–DP` matrix check, `verify_refactor` |
| `+bench` | `bench/*.bench.toml` present OR structured QA/retrieval datasets under `bench/`/`eval/`/`datasets/` | `testagent/bench/` runner, preflight gates, `bench compare` non-regression |

Hybrid repositories combine naturally—for example, a full-stack RAG product with login screens classifies cleanly as **`production` + `[+code, +ui, +rbac, +arch_fr, +bench]`**, while an exploratory RAG script classifies as **`prototype` + `[+code, +bench]`**.

`RepoProfiler` in `testagent/targets/triage.py` (`FR2`) acts as the single read-only 0-token structural intake engine, consolidating the shared repository scan paths previously split across `config.detect_repo_profile` and `bench/discover.py`.

### 3.3 Step-1 Triage User & Agent Experience (`testagent plan` vs `testagent triage`)

To avoid colliding with the existing `testagent triage` command (`commands/ops.py` — per-finding lifecycle suppression), CLI and MCP entrypoints keep strict semantic separation:

| Command / MCP Tool | Layer | Responsibility |
|---|---|---|
| `testagent plan <repo>` / `testagent_plan_check` | `FR7` (`smart.py`) | **Step-1 Project Intake Triage**: runs `RepoProfiler`, classifies `rigor` + `traits`, displays the **Triage Card**, writes `TESTAGENT_HOME/<target>/triage.toml`, and accepts `--confirm`, `--rigor`, and `--traits +x,-y`. Invoked automatically on first-time `testagent check <repo>`. |
| `testagent triage` / `testagent_set_lifecycle` | `FR7` (`ops.py`) | **Finding Lifecycle Disposition**: marks individual `Finding` fingerprints as `new`, `open`, `fixed`, `wont_fix`, or `false_positive` (`schema` table `findings`). |
| `testagent ledger {list,prune,rebaseline}` | `FR7` (`ops.py`) | **Ledger Operations**: inspects dead-end warnings, prunes expired entries, or explicitly re-baselines intentionally modified invariants. |

#### Triage Card Anatomy (CLI Text & Structured JSON)
`testagent plan <repo>` prints a deterministic, scannable **Triage Card** before running expensive probes:
1. **Target & Classification**: `<rigor> + [<traits>]` with exact file/manifest signals backing each choice and `triage_status` (`confirmed` or `unconfirmed_default`).
2. **Enabled Fast Lane**: exact probes that will run, expected runtime class, and active sovereignty ceiling (default `T0_LOCAL`, 0 cloud egress).
3. **Intentionally Disabled & Why**: every inactive trait or deferred cogentic mechanism (`Side-by-Side Verifier: OFF (escalation-only)`, `Process Advisor: OFF (requires >= 5 completed runs)`).
4. **Confirm or Override Actions**: copy-paste commands for `testagent plan <repo> --confirm`, `testagent plan <repo> --rigor high_risk --traits +bench,-ui --confirm`, or `testagent check <repo>`.

If `testagent check` executes without prior confirmation, the run records `triage_status = "unconfirmed_default"` explicitly in telemetry and reports rather than hiding the unconfirmed state.

### 3.4 Stage-2 Event-Driven Escalation (`PolicyRouter`, `FR7`) `[Implemented: v1.3 P0–P3]`

`PolicyRouter` lives in `testagent/smart.py` (`FR7`, respecting `testagent.arch.toml` by never introducing upward dependencies from `FR2`) and enforces hard run caps (`max_escalations_per_run`, `max_llm_calls`, `max_wall_clock_sec`, sovereignty ceiling):

| Escalation Trigger | Deterministic Signal | Activated Capability | Explicit Blocked / Abstain Status |
|---|---|---|---|
| **Clean fast pass** | Single-layer diff, `0` failures | Exit after Fast Lane | `skipped_by_policy` |
| **Repeated failure / oscillation** | `FixLoop` attempts `>= 2` OR same `finding_fingerprint` regresses across `>= 2` runs | Query/record `Dead-End Ledger` (`P0`); trigger `Side-by-Side Verifier` (`P2`) if `>= 2` candidate patches exist | `escalated_budget_exhausted` / `denied_by_sovereignty_tier` |
| **Structural boundary change** | Diff spans `>= 2` layers, deletes modules, or alters `FR–DP` edges | `verify_refactor` + mandatory `Human Comprehension Brief` (`P1`) | `skipped_by_policy` (unless `high_risk` or `--focus arch`) |
| **Benchmark regression** | `bench compare` surfaces `regressed_case_ids` or broken control `group` delta `< 0` | Flag `needs_human_decision` in `Human Comprehension Brief` (`P1`) + optional `Side-by-Side Verifier` (`P2`) | `escalated_budget_exhausted` |
| **Cross-run recurrence** | `completed_runs >= 5` AND same failure taxonomy recurs `>= 3` times | Schedule async read-only `Process Advisor` (`P3`) proposing `Standing Rules` | `insufficient_history` |

---

## 4. Protocol-First Code Analysis and Sandboxed Execution (`FR1`, `FR2`, `FR5`) `[Implemented: v1.2]`

- **Standard Interchange Protocols (`testagent/protocols/`)**:
  - `sarif.py`: Stdlib parsers for **SARIF 2.1.0** (`runs[].results[]`, URI normalization for Windows/POSIX) and generic compiler diagnostics (`path:line[:col]: message`). `StaticLintProbe` reads `commands.lint_sarif`, `commands.lint_diagnostics`, and `commands.syntax_check` and supports diff-baseline separation via `git diff -U0`.
  - `junit.py`: Stdlib parsers for **JUnit XML** (`--junitxml={junit_out}`) and native Go **`go test -json`** event streams, driving `TestSuiteProbe` multi-rerun flaky detection and `baselines` regression comparisons.
- **Unified Language Registry (`testagent/languages/`)**:
  - Declarative `LanguageSpec` entries for Python, JavaScript, TypeScript, Go, Rust, and Java define AST node categories (`identifier`, `comment`, `string`, `import`, `top_decl`), `builtin_names`, repro templates, and optional language hooks (`python_hooks.py` isolates `from __future__ import annotations` `F821` handling out of core lint).
  - Uninstalled optional `tree-sitter-<lang>` grammars fail closed (`denied_no_filter`) above `T1_TRUSTED_HOST`.
- **Sandboxed Execution & Core Code Probes (`testagent/sandbox/`, `testagent/probes/`)**:
  - `ExecSandbox` clones the target at a resolved git SHA into `TESTAGENT_HOME/sb/`, resolves target `.venv` / host executables cleanly (`sandbox/runner.py`), and removes Windows worktrees reliably with `WinError 5/32/145` exponential backoff (`rmtree_safe` in `sandbox/workspace.py`).
  - Core code probes: `static_lint`, `test_suite`, `guardrails` (emitting `tool_unavailable` cleanly on missing binaries), `claim_verifier` (optional tracker verification), `llm_review` (multi-model), `test_gap` (language-driven repros), `agent_explorer`, and `FixLoop` (automated sandbox patch + repro verification).

---

## 5. Privacy, 4-Tier Sovereignty Ladder, and Model Gateway (`FR2`) `[Implemented: v1.2]`

All outbound LLM payloads are governed by [testagent/data/permission_matrix.toml](testagent/data/permission_matrix.toml) and routed strictly through `testagent/privacy/` and `testagent/gateway/`:

| Tier | Policy Focus | Filtering & Screenshot Rules |
|---|---|---|
| `T0_LOCAL` | Local Ollama / host models | `raw` allowed for code, `ui_dom_tree`, and `ui_screenshot` |
| `T1_TRUSTED_HOST` | Trusted enterprise/private host | `raw` allowed per matrix; zero public internet egress |
| `T2_ENTERPRISE` | Managed enterprise cloud endpoints | `code_identifier = "raw"` permitted with NER/URL scoped strictly to non-code comments/strings (`treesitter_filter.py`); `SecretFilter`, `WordlistFilter`, and Presidio PII/infra run globally; `ui_dom_tree` pseudonymized; **`ui_screenshot` DENIED (`denied_by_policy`)** |
| `T3_PUBLIC` | Public cloud endpoints | Full Tree-sitter AST + Presidio + Secret + Wordlist pseudonymization via `TokenVault` (`vault.db`); **`ui_screenshot` DENIED** |

- `testagent/privacy/filters/treesitter_filter.py` provides universal AST identifier classification alongside legacy `py_ast.py` and `js_treesitter.py` helpers.
- `EgressAuditor` and `EgressGuard` verify every outbound slice before dispatch (zero silent bypass; missing grammar fails closed with `denied_no_filter`).
- `TieredRouter`, drivers (`ollama`, `openai_compat`, `agent_cli`, `gh_models`, `mock`), `BudgetTracker`, and `Rehydrator` enforce tier ceilings, rate/token budgets, deterministic pseudonym rehydration inside `ExecSandbox`, and zero-content rows in `receipts` and `egress_ledger`.

---

## 6. UI/UX Feature Map and Browser Verification (`FR4`, `FR5`) `[Implemented: v1.2]`

Playwright support ships as an optional extra (`requirements-ui.txt`); when absent, UI probes return `status="tool_unavailable"`.

- **Sandbox App Server & Loopback Fence (`ui/server.py`, `ui/browser.py`)**: Boots target dev servers on ephemeral `127.0.0.1:{port}` inside `ExecSandbox` (preferring target `.venv` when present), tears down the full OS process tree on exit, supports shared headless Chromium reuse (`TESTAGENT_REUSE_BROWSER=1`) with fresh incognito `BrowserContext` per check, configurable `wait_until` (`networkidle | load | domcontentloaded`) and `warmup_routes`, and aborts non-loopback requests cleanly (`blocked_external_origin`).
- **State-Transition `FeatureMap` & Synthetic Data (`ui/feature_map.py`, `ui/test_data.py`)**:
  - Static seed mining filters out backend JSON/WS/parameterized routes (`/api/*`, `/ws/*`, `/{id}`) and combines with bounded Playwright BFS + interactive SPA controls + authenticated post-login `UiStateNode` merging into `TESTAGENT_HOME/<target>/feature_map.json`.
  - Computes shortest verified precondition paths (`replay_feature_map_path`) and diff-impacted route subgraphs (`--diff-only`), rendering annotated Mermaid `stateDiagram-v2` coverage graphs.
  - `SyntheticTestDataFactory` synthesizes strictly non-PII valid, validation-error, auth-error, and file-upload payloads from form schemas.
- **Probes & Deterministic Replay Proof (`probes/ui_smoke.py`, `ui_user_sim.py`, `ui_vision.py`, `ui/replay.py`)**:
  - **`UiSmokeProbe` (0 LLM)**: checks runtime crashes (`pageerror`, `console.error`), WebSocket `socketerror`, network `>=400`, broken images, horizontal overflow & center-point occlusion, WCAG 2.1 contrast & `Tab`/`Escape` focus traps, Shadow DOM / same-origin `iframe` ARIA snapshots (`[ref=eN]`), masked visual regression diffs (`mask_selectors` + `ui approve-baseline`), multi-role `StorageState` anonymous RBAC bypass (`ui_rbac_bypass`), chaos `/api/*` `503` survival, CWV `CLS`, reload persistence, and zero-content JSON API key/contract/security-header audits.
  - **`UiUserSimProbe` + `FixLoop`**: explores uncovered Feature Map branches via JSON-only actions (`click`, `fill`, `set_input_files`, `drag_and_drop`, `fill_richtext`, `open_popup`, etc.); every `report_issue` must compile to a standalone replay script and fail in a fresh `BrowserContext` before reaching `status="proven"`. Both `FixLoop` and MCP `testagent_verify_fix` restart `SandboxAppServer` against candidate patches.
  - **`UiVisionProbe`**: local/trusted vision audit bounded strictly to `[T0_LOCAL, T1_TRUSTED_HOST]`.

---

## 7. Architecture Entropy and Axiomatic `FR–DP` Governance (`FR3`, `FR5`) `[Implemented: v1.2]`

- **Deterministic Polyglot `ArchMap` (`testagent/arch/analyzer.py`)**:
  - Parses internal imports across Python, JS/TS, Go, Rust, and Java while applying `_DEFAULT_ARCH_EXCLUDES` (vendor/minified bundles) and `<script src="...">` HTML entrypoint discovery.
  - Detects: `arch_cycle` (Tarjan SCCs `>= 2`), `arch_duplicate_impl` (normalized AST subtree clones), `arch_ssot_drift` (`os.environ`/`process.env`/`os.Getenv` spread across `>= 3` modules without canonical owner), `arch_temporal_coupling` (`git log` co-change mining), `arch_shallow_module`, `arch_god_module`, and `arch_dead_module`, summarizing them into a weighted `entropy_score`.
- **Dual-Mode Rules & Axiomatic `FR–DP` Matrix (`arch/rules.py`, `arch/fr_matrix.py`)**:
  - Validates both `profile.toml` `[arch]` and optional in-repo read-only `testagent.arch.toml` fail-closed (`arch_layer_violation`, `canonical_owners`, `arch_entropy_regression`). `testagent arch init-rules [--with-fr]` synthesizes starter layer and `[[functional_requirements]]` rules (`testagent_arch_init_rules` in MCP).
  - `build_fr_design_matrix` evaluates `FR_i -> DP_j` cells (`self`, `overlap`, `import`, `transitive`, `co_change`), computes Tarjan SCCs and topological ordering, and classifies the architecture strictly as `uncoupled | decoupled | coupled`, flagging `arch_fr_coupled`, `arch_fr_upper_triangle`, and `arch_fr_unmapped`.
- **Advisory & Closed-Loop Refactor Verification (`probes/arch_advisor.py`, `arch/verifier.py`)**:
  - `RefactorTask` pools prioritize deletions/consolidations with reverse callers and baseline tests; `ArchAdvisorProbe` applies privacy-filtered Ousterhout Deletion Tests.
  - `verify_refactor_in_sandbox` (`testagent arch verify-refactor` / MCP `testagent_verify_refactor`) clones a candidate SHA into `ExecSandbox` and verifies `expect_deleted` absence + zero remaining importers, `entropy_delta <= entropy_budget_delta`, zero new cycles/layer violations, `fr_ok`, and optional test suite pass.

---

## 8. Data-Driven Benchmark Factory (`FR2`, `FR6`, `FR7`) `[Implemented: v1.2]`

TestAgent's benchmark subsystem splits benchmark truth from evaluation methodology: **target benchmarks and datasets stay in the target repo; versioned recipes, statistical rigor, and zero-content reporting live in `testagent/bench/`**.

### 8.1 Pipeline & Shipped Capabilities

```
discover.py -> plan.py -> draft.py (TESTAGENT_HOME drafts; `bench init --confirm`)
                                 |
target bench/*.bench.toml -> spec.py -> gates.py -> adapters.py (arms) -> runner.py -> stats.py -> compare.py -> report.py
```

- **Target Spec (`bench/spec.py`)**: Strict Pydantic (`extra="forbid"`) contract for `bench/<name>.bench.toml` defining dataset path + SHA-256, `arms` (`command`, optional per-arm `timeout_sec` and `env`), pinned `recipe = "<name>@<major>"` cases, `gates` (including optional `gold_sensitivity_mode = "strict" | "sample" | "off"`, defaulting to `"strict"`), RNG `seed`, and `bootstrap_resamples`.
- **Discovery, Planning & Human-Confirmed Drafting (`discover.py`, `plan.py`, `draft.py`)**: Scans repository layout/headers structurally (zero project-name hardcoding) and emits drafts strictly under `TESTAGENT_HOME/bench-drafts/<target>/` after confirmation (`bench init --confirm`).
- **Versioned Recipe Library (`bench/recipes/`)**:
  - `retrieval.recall_at_k@1`
  - `classification.accuracy@1`
  - `qa.grounded@1` (supports `group` bucketing such as healthy control groups, deterministic scoring of `facts` recall, zero `stale_values` leakage, `doc_id` citation set membership, and `is_none` abstention accuracy).
- **Preflight Gates (`bench/gates.py`)**: Verifies dataset SHA-256 identity across arms, `min_gold_coverage`, per-recipe synthetic positive/negative `scorer_selftest`, and gold-sensitivity leakage checks (explicitly annotated in reports when `gold_sensitivity_mode = "off"`).
- **Isolated Execution & Whitelisted Telemetry (`bench/adapters.py`, `runner.py`)**:
  - Supports both `.csv` and `.jsonl` datasets and `--arm <name>` single-arm execution.
  - Gold labels never cross into adapter invocations. Command adapters may return an optional `telemetry` object (`latency_ms`, `prompt_tokens`, `completion_tokens`, `tool_rounds`, `tool_errors`, `tool_recovered`, `cache_hit`); runner aggregates `latency_p50_ms`, `latency_p95_ms`, mean tokens, mean `tool_rounds`, `tool_recovery_rate`, and `cache_hit_rate`.
  - Persists sanitized per-case rows (`dataset`, `arm`, `case_id`, `group`, `correct`, `sub_metrics`, `telemetry` — zero query/gold/answer text) inside saved JSON result documents (`result_document`).
- **Paired Statistics & A/B Comparison (`bench/stats.py`, `compare.py`, `report.py`, `commands/bench.py`)**:
  - Stdlib-only exact two-sided McNemar and seeded paired bootstrap CIs.
  - `testagent bench compare <baseline.json> <candidate.json> [--out <diff.json>]` validates `spec_hash` equality, computes overall and per-`group` signed deltas + 95% CIs, telemetry deltas, `improved / regressed / tied` counts, and lists all `regressed_case_ids`.
  - Exposed over CLI (`testagent bench {init,validate,run,report,compare}`) and MCP (`testagent_bench_validate`, `testagent_bench_run`, `testagent_bench_compare`).
- **Note on Persistence Boundary**: Benchmark runs persist as deterministic zero-content JSON/Markdown report documents (`result_document`), keeping raw scoring datasets and per-case payloads decoupled from `findings.db`; `SCHEMA_VERSION = 5` (`v1.4-C`, Section 9.3) indexes `bench_spec_hash` provenance in `causal_memory_entries` without duplicating per-case scorecards.

### 8.2 Verification & Anti-Hardcoding Contract (`tests/bench/test_bench_[a-i]_*.py`)

| Group | Contract Verified | Group | Contract Verified |
|---|---|---|---|
| **A** | Spec contract (`extra="forbid"`, pinned major mismatch error, single-field spec hash sensitivity) | **E** | Isolation & privacy (zero target writes, canary string absence, dataset hash gate failure -> `gate_failed`) |
| **B** | Generalization (archetype matrix, rename invariance, decoy invariance, abstain on unrelated repo, multi-dataset tie reporting) | **F** | Report fidelity (every metric traces to stored sanitized rows; telemetry fields always present) |
| **C** | Exact statistics (known pass/fail counts, hand-computed McNemar exact *p*, deterministic seed replay, low-N flag) | **G** | Anti-hardcoding guards (source denylist scan + planted hardcode/fixed-top-k/skipped-gate mutant checks) |
| **D** | Adapter calibration (honest adapter passes; lookup cheater & gold-reading mutant caught) | **H–I** | `classification.accuracy@1`, `qa.grounded@1`, `bench compare` (`spec_hash` mismatch fail), adapter telemetry, and `--confirm` human draft gate |

### 8.3 Non-Regressive & Anti-Overfitting Gates `[Implemented: v1.4-A]`

To prevent candidate improvements from trading quiet regressions, statistical noise, excessive token bloat, or dataset leakage for headline score bumps, `testagent/bench/` adds four deterministic zero-LLM gates grounded in **GUARD** and **RRSI**:

1. **4-Quadrant Directional Regret Partition (`GUARD`)**: `bench compare` refines paired outcomes from coarse `improved / regressed / tied` counts into four mutually exclusive quadrants weighted by directional regret `Priority(c) = Δ_hurt(c) + Δ_gap(c) ∈ {0, 1, 2}`:
   - `regressed` (`1 -> 0`, `Δ_hurt = 1`, `Priority = 2` — highest repair priority)
   - `unsolved_gap` (`0 -> 0`, `Δ_gap = 1`, `Priority = 1`)
   - `improved` (`0 -> 1`)
   - `mastered_held` (`1 -> 1`, `Priority = 0` — pinned invariant against regressions)
   Reports emit `hurt_rate`, `gain_rate`, `net_delta`, and `regret_queue` ordered strictly by `Priority`.
2. **Promotion Gate Modes (`GUARD` Theorem 1)**: `testagent bench compare` supports `--gate-mode {none, soft_hurt, strict_non_regression}` (defaulting to `none` to preserve backward-compatible informational diffs; or declared fail-closed via optional `[compare_gate]` in `bench/*.bench.toml`):
   - `soft_hurt`: requires `net_delta > hurt_rate` (equivalently `gain_rate > 2 * hurt_rate`), zero regressions on explicitly declared control groups (`group.delta >= 0`), and `net_delta > noise_floor_delta`.
   - `strict_non_regression`: requires `hurt_rate == 0`, zero declared control-group regressions, and `net_delta >= noise_floor_delta`.
   - **No-Invalidation & Explicit-Group Contracts**: `[compare_gate]` is a comparison-time policy and is excluded from `BenchSpec.spec_hash()` so tuning gate thresholds never invalidates historical `baseline.json` files (`gates.leakage_screen` remains inside `[gates]`). Control groups are declared explicitly via `--control-groups` or `[compare_gate].control_groups` (no hardcoded group names; missing declared groups fail closed).
   - **Two-Level Aggregation & Target Bridge**: Multi-pair comparisons emit per-pair `gate` objects plus a top-level fail-closed `overall_gate` prioritizing `reject_control_group > reject_soft_hurt > reject_cost_budget > reject_noise_band > promote`. Passing optional `--target <name>` to `testagent bench compare` or `testagent_bench_compare` bridges verdicts into `causal_memory_entries`, `bench_group_floor` invariants, and `TESTAGENT_HOME/<target>/latest_bench_compare.json` (auto-discovered by `testagent brief` when `--compare` is omitted; default without `--target` stays side-effect-free).
3. **Empirical Noise Band `δ` and `L2` Token/Latency Complexity Gate (`RRSI`)**:
   - **Noise floor `δ`**: rejects `|net_delta| <= δ` (configured `noise_floor`, baseline multi-run variance, or paired bootstrap CI spanning zero) as `reject_noise_band` so noise fluctuations never count as improvements.
   - **`L2` cost budget**: evaluates existing `compare.py` `telemetry` deltas against `Δ_total_tokens <= β_0 + β_1 * max(net_delta, 0)` (and optional `p95` latency budget). When token/latency bloat exceeds allowed score-paid headroom, emits `reject_cost_budget`; when telemetry is missing, emits `cost_gate_status = "telemetry_unavailable"` rather than silently passing.
4. **Deterministic Pre-Eval Leakage Screen (`RRSI` -> `bench/gates.py`)**: Optional zero-LLM preflight gate `GATE_LEAKAGE_SCREEN` (`gates.leakage_screen = true`) generalizes TestAgent's anti-hardcoding checks into a read-only runtime screen over configured arm scripts and target paths, failing preflight (`gate_failed`) if literal benchmark `case_id` strings, dataset filenames, or gold paths appear hardcoded.

---

## 9. State, Storage, and Zero-Content Ledger Architecture (`FR2`)

All persistent state resides under `TESTAGENT_HOME/<target>/` in SQLite WAL (`findings.db` via `FindingsStore`, `vault.db` via `TokenVault`) and target-local artifacts (`profile.toml`, `feature_map.json`, `latest_plan.json`, `runs/<run_id>/`).

### 9.1 Base SQLite Schema (`SCHEMA_VERSION = 1–3`, `testagent/store/db.py`)

| Table | Purpose | Zero-Content Guarantee |
|---|---|---|
| `runs` | Run lifecycle, `target_sha`, `since_sha`, `status`, `matrix_hash` | Metadata & hashes only |
| `findings` | Finding registry keyed by `fingerprint` + `lifecycle` state | Structural finding JSON only |
| `finding_events` | Audit trail of lifecycle transitions (`triage` / `verify_fix`) | Event enum + fingerprint only |
| `receipts` | Model gateway calls (`tier`, `model`, `prompt_sha256_16`, `latency_ms`, `tokens_in/out`, `ok`) | Prompt SHA prefix & counters only |
| `egress_ledger` | Pre-egress privacy gate record (`files_sent`, `files_denied`, redacted category counts, `audit_result`) | Aggregate counts & audit enum only |
| `baselines` | Last test suite pass/fail integer baseline per SHA | Integer counts only |
| `ui_coverage_ledger` | Per-run Feature Map state/edge coverage ratios | Counts & ratios only |
| `ui_baselines` | Approved route/viewport screenshot path & `pixel_sha256_16` | Hash & local path only |
| `arch_baselines` | Architecture module/edge/cycle/entropy metric snapshots | Integer graph metrics only |

### 9.2 Implemented SQLite Schema (`SCHEMA_VERSION = 4`, `testagent/store/ledger.py`) `[Implemented: v1.3 P0]`

Migration from `v1`/`v2`/`v3` to `SCHEMA_VERSION = 4` preserves all existing rows and adds four zero-content tables:

1. **`triage_profiles`**: `(target PRIMARY KEY, rigor, traits_json, confirmed, policy_hash, signals_json, updated_at)`
2. **`dead_end_attempts`**: `(attempt_id PRIMARY KEY, target, finding_fingerprint, hypothesis_hash, context_hash, oracle_id, failure_taxonomy, commit_sha, run_id, ttl_runs, seen_run_index, status, created_at)`
   - **Deterministic Hypothesis Hash**: `hypothesis_hash = sha256(sorted(canonical_target_symbols) + normalized_ast_or_token_diff_skeleton + oracle_id)`. Hashing structural skeleton rather than raw line comments prevents trivial variable/whitespace renames from bypassing duplicate detection while still permitting genuinely distinct fix strategies on the same symbol.
   - **Context Staleness & Anti-Lockout**: `context_hash = sha256(sorted(touched_file_blob_shas) + oracle_signature)`. Dead-end entries transition automatically from `active` to `stale_context` whenever `context_hash` changes, or to `expired` once `seen_run_index + ttl_runs <= current_run_index`. `stale_context` rows are surfaced purely as low-priority advisories and **never** lock out new attempts.
3. **`verified_invariants`**: `(invariant_id PRIMARY KEY, target, oracle_type, oracle_ref, spec_hash, last_verified_sha, status, confirmed_by, updated_at)`
   - Scoped to `production` and `high_risk` rigor targets (`prototype` skips invariant persistence).
   - **Anti-Drift Semantics**: `oracle_type` in `{pytest_nodeid, arch_rule, bench_group_floor, ui_route_contract}`. When an `active` invariant fails under a new commit, the ledger transitions it to `invariant_broken_needs_decision` rather than guessing whether the break is a bug or intentional evolution. Human operators either fix the regression or confirm evolution via `testagent ledger rebaseline <id>` (recording new `spec_hash` and `last_verified_sha`).
4. **`adversarial_comparisons`**: `(comparison_id PRIMARY KEY, target, run_id, candidate_hashes_json, verdict_code, flaw_tags_json, model_tier, latency_ms, tokens_in, tokens_out, created_at)`

### 9.3 Implemented SQLite Schema (`SCHEMA_VERSION = 5`, `testagent/store/ledger.py`) `[Implemented: v1.4-C]`

Lossless migration from `v1`–`v4` to `SCHEMA_VERSION = 5` lands prior to `v1.4-B` offline replay, preserving all existing tables while closing runtime `v1.3` ledger pipes and enabling continual cross-model provenance:

1. **`runs.run_context_json` (nullable column) & Runtime Pipe Closure**: Records structural per-run metadata (`rigor`, `traits`, `mode`, `max_tier`) to power scoped `[iff]` offline historical replay in `v1.4-B` (pre-`v5` `NULL` rows explicitly report `context_fallback_runs` during replay). Simultaneously in `testagent/smart.py`, `run_project_plan` / `run_smart_check` synchronize `triage_profiles` snapshots, auto-record/evaluate deterministic `verified_invariants` when `rigor in {"production", "high_risk"}`, and load `standing_rules.toml` in `build_smart_plan()` while updating `hits_since_approval` / `runs_since_last_hit` in `run_smart_check()`.
2. **`list_run_replay_events` Zero-Content Projection (`FR2`)**: Joins `runs`, `finding_events`, and `findings` in chronological order projecting strictly `{run_id, run_context, events: [{fingerprint, event, category, severity, status, lifecycle, path}], dead_end_taxonomies, broken_invariant_types}` — raw `title`, `evidence`, `repro`, and prompt text are barred.
3. **`causal_memory_entries`**: `(entry_id PRIMARY KEY, target, root_cause_taxonomy, action_kind, action_signature_hash, scope_predicates_json, predicted_effect, observed_effect, observed_delta_json, outcome_class, model_tier, model_id, bench_spec_hash, commit_sha, run_id, provenance_json, status, created_at)`
   - **SIM Continual Memory Semantics**: Groups verification/repair interventions by `root_cause_taxonomy` across both positive and negative outcomes (`outcome_class in {helped, neutral_noise, regressed, dead_end}`), tracking `predicted_effect` vs. deterministic `observed_effect` / `observed_delta_json` and flagging prediction mismatches (`predicted != observed`).
   - **Cross-Model & Cross-Benchmark Provenance Drift**: Automatically marks/counts prior entries as `cross_model_unverified` or `cross_bench_unverified` whenever `model_id` or `bench_spec_hash` changes, surfacing drift counts compactly in `Human Comprehension Brief` instead of assuming old-model heuristics generalize.
   - **Anti-Prompt-Pollution Firewall (`Dream-RSI` Fig. 6)**: Causal memory is strictly barred from raw narrative prose injection into LLM prompts; it is consumed deterministically by `PolicyRouter`, `Process Advisor`, and `Comprehension Brief` (or as bounded typed enums/counts).

---

## 10. Feedback, CI/CD, MCP Server, and Plugin Distribution (`FR6`, `FR7`) `[Implemented: v1.2]`

- **Multi-Format Reports (`feedback/report.py`, `html_report.py`, `sarif_export.py`)**: Emits `report.json`, `report.md`, self-contained interactive `report.html` (severity/status filters, inline visual baseline/diff previews, Mermaid `ArchMap` + `FeatureMap` diagrams, XSS-safe `html.escape`), and round-trip-validated **SARIF 2.1.0** (`report.sarif`). `compute_ci_gate_exit_code` fails on `proven` and `corroborated` findings meeting `--fail-on` with `lifecycle != "wont_fix"`.
- **CI Templates (`feedback/ci_templates.py`)**: `testagent ci init --provider {github,gitlab}` emits workflows with `--testagent-repo`, optional Playwright Chromium install, `TESTAGENT_HOME` caching, SARIF upload, and Mermaid step summaries.
- **MCP Server (`feedback/mcp_server.py`)**: Stdio JSON-RPC 2.0 server exposing **17 shipped tools** (`testagent_list_findings`, `testagent_get_finding`, `testagent_latest_run`, `testagent_verify_fix`, `testagent_set_lifecycle`, `testagent_arch_map`, `testagent_arch_plan`, `testagent_verify_refactor`, `testagent_check`, `testagent_plan_check`, `testagent_comprehension_brief`, `testagent_process_advisor`, `testagent_arch_init_rules`, `testagent_full_audit`, `testagent_bench_validate`, `testagent_bench_run`, `testagent_bench_compare`), and **2 built-in prompts** (`testagent_full_suite_with_fr`, `testagent_refactor_closed_loop`). `commands/execution.py` injects `check_runner` and `plan_runner` into `McpServer` so `feedback` never imports `cli`/`smart`.
- **Packaging & Dual-Agent Plugins (`pyproject.toml`, `testagent/data/`, `testagent/plugin_bundle/`, `install.py`)**: PEP 517 installable console entrypoint (`testagent`), single-source defaults and `SKILL.md` / `AGENTS.md`, `testagent setup [--with-ui]`, and `testagent install-plugin --agent {agy,claude,all}`.

---

## 11. Cognitive and Stabilized Verification Harness (`v1.3`–`v1.4` Implemented)

### 11.1 `v1.3` Cogentic-Inspired Cognitive Harness (`P0`–`P3`) `[Implemented: v1.3]`

Adapts the orchestration breakthroughs from **Cogentic** (Cai et al., 2026, `arXiv:2609.40324v2`; local archive: [cogentic-2609.40324v2.pdf](docs/papers/cogentic-2609.40324v2.pdf)) to software verification—preserving Cogentic's verifiable memory, adversarial comparison, process reflection, and human-comprehension safeguards while anchoring every step in TestAgent's deterministic oracles and Step-1 Triage budgets:

| Phase | Deliverables | Cogentic Mapping | Token Cost (Clean Run) | Key Success Criterion |
|---|---|---|---|---|
| **P0** | Unified `RepoProfiler` + Orthogonal `rigor × traits` Triage + `testagent plan` / `testagent_plan_check` + `PolicyRouter` + `schema v4` (`triage_profiles`, `dead_end_attempts`, `verified_invariants`, `testagent ledger`) | §2.3 Attempt record & verified ledger | `0` | Stops repeated `FixLoop` dead-ends without false lockouts (`stale_context`) and eliminates `testagent triage` command ambiguity |
| **P1** | Deterministic 1-page **`Human Comprehension Brief`** (`feedback/comprehension.py`, `testagent brief`, `testagent_comprehension_brief`) | §4 Generation outpacing human understanding | `0` (deterministic rollup) | Compresses `FR–DP` deltas, invariant breaks/rebaselines, `bench compare` group shifts & `regressed_case_ids`, dead-end hits, and a bounded `needs_human_decision` checklist into 1 page |
| **P2** | On-demand **`Side-by-Side Adversarial Verifier`** (`probes/adversarial_compare.py`) | §2.2 Side-by-Side verifier ("guilty until justified") | `0` on clean runs; bounded on escalation | Compares `>= 2` candidate patches or baseline-vs-candidate `bench` regressions; requires artifact citations (`unsubstantiated_claim` rejects unsupported arguments); supports first-class `both_flawed` feeding `Dead-End Ledger`; enforces `T0`–`T3` `EgressGuard` |
| **P3** | Structurally firewalled Read-Only **`Process Advisor`** & **`Standing Verification Rules`** (`feedback/process_advisor.py`, `testagent advisor`) | §2.4 Independent Process Advisor (no domain/code opinion) | Async cross-run only; `0` inner-loop tokens | Input DTO receives **only** `FindingsStore` statistical aggregates (physically barred from target code/diffs/prompts); enforces cold-start (`runs >= 5`, `recurrence >= 3`); emits `proposed` rules under `TESTAGENT_HOME/standing_rules/` requiring `advisor approve` and retiring after `M` zero-hit runs |

### 11.2 `v1.4` Stabilized Non-Regressive Harness (`v1.4-A`–`v1.4-D`) `[Implemented: v1.4]`

Selectively integrates the deterministic stabilization, regularization, causal memory, and offline replay primitives from the Google 2026 RSI paper stack while preserving zero-write isolation, zero new dependencies, and `testagent.arch.toml` (`entropy_budget_delta = 0`):

| Phase | Deliverables & Layer | Paper Lineage | Token Cost (Clean Run) | Key Success Criterion |
|---|---|---|---|---|
| **`v1.4-A`** | Benchmark Directional Regret (`Priority = Δ_hurt + Δ_gap`), `Soft-HURT` / `strict_non_regression` promotion gate (`--gate-mode none` default), noise floor `δ`, `L2` token/latency gate, deterministic `GATE_LEAKAGE_SCREEN` (`FR2`) | **GUARD** (`§4`, Thm. 1) + **RRSI** (`§3`) | `0` | Prevents headline benchmark bumps from hiding newly broken cases, statistical noise, token bloat, or hardcoded `case_id` leakage |
| **`v1.4-B`** | `StandingVerificationRule` `[iff <scope>]` predicates (`rigor_in`, `required_traits`, `path_globs`, `min_severity`; max 1 narrowing revision before retirement) + zero-LLM `testagent advisor replay` / `testagent_process_advisor` (`action="replay"`) over zero-content `ReplayWorldRun` snapshots (`FR6`, `FR7`) | **GUARD** (`[iff]` repair) + **Dream-RSI** (`§3`) | `0` (offline SQLite replay) | Computes `historical_true_hits`, `historical_false_alarms`, `precision_proxy`, and `estimated_escalation_overhead_rate` before activation; `advisor approve` gates on passing replay unless `--force-override` is explicitly audited |
| **`v1.4-C`** | `SCHEMA_VERSION = 5` (`runs.run_context_json`, `causal_memory_entries`) grouping positive/negative interventions by root cause with predicted-vs-observed deltas and `cross_model_unverified` / `cross_bench_unverified` drift markers (`FR2`, `FR6`) | **SIM** (`§3`–`§4`) + **Dream-RSI** (Fig. 6) | `0` | Prevents stale single-model or single-benchmark rules from misbehaving across model/dataset switches without injecting narrative prose into prompts |
| **`v1.4-D`** | `FixLoop` & `Comprehension Brief` Directional Regret queue (`[P2]` regressions ahead of `[P1]` gaps) + `FixLoop` `L0`-annealed edit-surface cap tightening `max_files` / `max_changed_lines` across retry rounds + `causal_memory_entries` recording (`FR6`, `FR7`) | **GUARD** (Priority Pinning) + **RRSI** (`L0` Annealing) | `0` on clean runs | Repairs `Priority = 2` fresh regressions before `Priority = 1` unsolved gaps, pins `Priority = 0` invariants, and fails closed (`escalated_budget_exhausted`) on edit sprawl |

#### Explicit `v1.4` Non-Goals
1. **No autonomous target-code mutation**: TestAgent remains a strictly read-only verification oracle and never executes `Harness²`-style self-modification against target repositories.
2. **No LLM-as-a-judge leakage critics**: `GATE_LEAKAGE_SCREEN` stays purely deterministic and runnable offline with zero model dependencies.
3. **No narrative history injection into prompts**: Historical failures and causal records are consumed exclusively through typed tables, `[iff]` rules, and offline replay metrics.
4. **No architectural drift or external dependency creep**: All `v1.4` modules slot into `FR2`/`FR6`/`FR7` with zero new `requirements.txt` packages and zero `testagent.arch.toml` boundary changes.

---

## 12. References and Revision History

### References

1. **Cai, Y., Gupta, V., Jiang, Y., Liaw, C., Mehta, A., Velegkas, G., & Wang, D. (2026).** *Cogentic: Multi-Agent Orchestration for Automated Proof Discovery*. Google Research, `arXiv:2609.40324v2 [cs.AI]` (Oct 1, 2026). Project page: https://sites.google.com/view/cogentic. Local archive: [docs/papers/cogentic-2609.40324v2.pdf](docs/papers/cogentic-2609.40324v2.pdf).
2. **Novikov, A., Vũ, N., Eisenberger, M., Dupont, E., Huang, P.-S., Wagner, A. Z., Shirobokov, S., Kozlovskii, B., Ruiz, F. J. R., Mehrabian, A., et al. (2025).** *AlphaEvolve: A coding agent for scientific and algorithmic discovery*. `arXiv:2506.13131`.
3. **Lin, H., Woodruff, D. P., Deng, Y., Mao, J., Zuo, S., & Mirrokni, V. (2026).** *Stellar Colosseum: A many-agent harness for long-horizon research in mathematics and theoretical computer science*. `arXiv:2609.15983`.
4. **Schmitt, J., Gehrunger, T., Dekoninck, J., Bérczi, G., Kreitner, U., Price, L., & Holmes, D. (2026).** *ProofCouncil: An LLM agent for solving open mathematical problems*. `arXiv:2607.09474`.
5. **Zheng, D., von Glehn, I., Zwols, Y., Beloshapka, I., Buesing, L., Roy, D. M., Wattenberg, M., Georgiev, B., Schmidt, T., Cowie, A., et al. (2026).** *AI Co-Mathematician: Accelerating mathematicians with agentic AI*. `arXiv:2605.06651`.
6. **Xu, R., Chen, Y., CuiZhu, Z., Mishra, B. D., Ming, Y., Yu, H., Han, R., Lee, C.-Y., & Pfister, T. (2026).** *Harness²: Recursive Agent Harnessing for an Open World*. `arXiv:2610.14224v1` (Oct 9, 2026). Local archive: [docs/papers/Harness^2 Recursive Agent Harnessing for an Open World.pdf](docs/papers/Harness%5E2%20Recursive%20Agent%20Harnessing%20for%20an%20Open%20World.pdf).
7. **Xia, P., Han, R., Wang, Z., Chen, Y., Zhuang, Y., Lee, Y., Huang, C., Yu, H., CuiZhu, Z., Ming, Y., Yao, H., Gokturk, B., Pfister, T., & Lee, C.-Y. (2026).** *RRSI: Regularized Recursive Self-Improvement of Agent Harnesses*. `arXiv:2609.24972v3` (Oct 4, 2026). Local archive: [docs/papers/RRSI Regularized Recursive Self-Improvement of Agent Harnesses.pdf](docs/papers/RRSI%20Regularized%20Recursive%20Self-Improvement%20of%20Agent%20Harnesses.pdf).
8. **Zhang, M., Kang, X., Ming, Y., Chen, Y., Yu, H., Zhuang, Y., & Lee, C.-Y. (2026).** *GUARD: Stabilizing Recursive Self-Improvement with Regret Guidance*. `arXiv:2611.23476v1` (Nov 17, 2026). Local archive: [docs/papers/GUARD Stabilizing Recursive Self-Improvement with Regret Guidance.pdf](docs/papers/GUARD%20Stabilizing%20Recursive%20Self-Improvement%20with%20Regret%20Guidance.pdf).
9. **Yu, X., Xia, F., Pan, J., Tang, Y., Liu, C., Yu, A., Jiang, S., Chen, Y., Xue, L., & Yu, T. (2026).** *Self-Improvement Memory Enables Continual Recursive Self-Improvement*. `arXiv:2611.18856v2` (Nov 29, 2026). Local archive: [docs/papers/Self-Improvement Memory Enables Continual Recursive Self-Improvement (1).pdf](docs/papers/Self-Improvement%20Memory%20Enables%20Continual%20Recursive%20Self-Improvement%20%281%29.pdf).
10. **Zheng, T., Wu, X., Zhang, Z., He, Z., Zhang, C., Coleman, B., Wei, R., Bai, D., Liu, H., Liu, R., Wang, X., Zhuan, Y., Kang, W.-C., Xiang, R., Huang, H., Cheng, X., & Guo, Y. (2026).** *Dream-RSI: Recursive Self-Improvement through Evolving Worlds*. `arXiv:2609.14858v2` (Oct 6, 2026). Local archive: [docs/papers/Dream-RSI Recursive Self-Improvement through Evolving Worlds.pdf](docs/papers/Dream-RSI%20Recursive%20Self-Improvement%20through%20Evolving%20Worlds.pdf).

### Revision History

| Version | Milestone Summary | Key Anchor Commits |
|---|---|---|
| **`v0.3`** | Protocol-first static lint (`SARIF 2.1.0`), `JUnit XML` / `go test -json`, declarative `LanguageSpec`, privacy boundary, `init --repo --ref` | `5fa2aa9`–`8c41f86` |
| **`v0.4`–`v0.7`** | Optional Playwright `FeatureMap`, synthetic data, `UiSmokeProbe`, `UiUserSimProbe` replay `FixLoop`, RBAC/chaos/CLS, `T0_LOCAL` vision, SARIF gate, WCAG/Shadow DOM/API audit, interactive `report.html` | `05fad2e`–`619532b` |
| **`v0.8`** | Venv tool resolution, non-UI seed filtering, external CI templates, `testagent check` adaptive CLI | `Y1`–`Y4` |
| **`v0.9`–`v1.1`** | Polyglot `ArchMap`, `testagent.arch.toml` 7-layer DAG, PEP 517 packaging & dual AGY/Claude plugins, signal denoising, Axiomatic `FR–DP` matrix (`FR1`–`FR7`), `testagent_full_audit` | `829a29e`–`6f62528` |
| **`v1.2`** | Benchmark factory Phase 1–2 (`retrieval`, `classification`, `qa.grounded@1`), `bench compare`, telemetry aggregation, `gold_sensitivity_mode`, `scorer_selftest`, 3 bench MCP tools, `cli.py` -> `commands/` split (`227` offline tests passing at `6ad3239`) | `00b5eb9`, `6ad3239` |
| **`v1.3`** | Unified `RepoProfiler` + `rigor × traits` Step-1 `testagent plan` / `testagent_plan_check`, `PolicyRouter`, zero-content ledgers (`schema v4`), `Human Comprehension Brief`, on-demand `Side-by-Side Verifier`, read-only `Process Advisor` (`17` MCP tools) | `4464d4c`–`800c5f8` |
| **`v1.4`** | Stabilized non-regressive gates (`v1.4-A` Directional Regret + `Soft-HURT` + `δ` noise band + `L2` cost + leakage screen), `[iff]` predicates + offline `advisor replay` (`v1.4-B`), `SCHEMA_VERSION = 5` `causal_memory_entries` & runtime ledger pipe closure (`v1.4-C`), Directional Regret queue + `L0`-annealed `FixLoop` cap (`v1.4-D`), and Streamlit/Gradio & nested Python UI auto-detection (`256` offline tests passing) | `6c655af`–`223e0cc` (`a8eeede` Python UI) |
