# ReleaseManager Architecture and Methodology Design

This document captures the engineering methodology, multi-layer source code review practices, application validation strategies, and release pipeline mechanics derived from Lauren Tan's (`@poteto`) open-source tooling and engineering talks. It serves as the foundational blueprint for designing and building **ReleaseManager**.

---

## 1. Reference Sources and Research Baseline

This synthesis is grounded in direct inspection of the following primary sources:

- **GitHub Repositories & Plugins**
  - [`cursor/plugins/pstack`](https://github.com/cursor/plugins/tree/main/pstack) (`v0.15.46`, authored by Lauren Tan): 22 operational playbooks, 30+ composable skills, 24 engineering principles, a deterministic TypeScript PR policy engine (`scripts/watch-pr/`), a TLA+/TLC visual statechart model checker (`skills/statechart/`), and the `benny` Slack issue-triage, reproduction, and verification automation pack.
  - [`poteto/verification-skill-example`](https://github.com/poteto/verification-skill-example): Reference blueprint for a project-local verification skill (`verify-atlas`), a dedicated control CLI (`control-atlas.mjs`), and a ~30-file behavior-level feature map under `references/features/`.
  - [`poteto/noodle`](https://github.com/poteto/noodle): Go-based skill orchestrator built around a culinary *mise en place* (`mise.json`) scheduling loop, isolated git worktrees, a serialized merge queue, and a 3-mode trust dial (`manual`, `supervised`, `auto`).
  - [`poteto/brainmaxxing`](https://github.com/poteto/brainmaxxing): Persistent markdown memory vault, principle-grounded `/review` pipeline, and `/reflect` cross-session learning loop.
  - [`cursor/plugins/orchestrate`](https://github.com/cursor/plugins/tree/main/orchestrate) & [`cursor/plugins/cursor-team-kit`](https://github.com/cursor/plugins/tree/main/cursor-team-kit): Companion cloud verifier handoff schema (`verifier.md`), global Andon cord (`andon-block.md`), `/deslop`, `control-ui`, and `control-cli`.
  - [`deterministic-machines/deslop-please`](https://github.com/deterministic-machines/deslop-please) (`v0.2.0`): Ousterhout deep-modules architectural linter grounded in *A Philosophy of Software Design*, defining non-gameable checks for `tangle`, `field-leak`, `shallow-module`, `time-in-test`, `wide-directory`, and `long-file`, monotonic debt allowlists with subset shrinking, and 80-column box-drawing terminal pictures.
- **X Profile & Talks**
  - X profile (`https://x.com/poteto`, bio: `grok @bot at @SpaceXSI. react compiler core team, prev cursor, meta, netflix`).
  - AI Engineer CODE 2026 talk *"All Code Is Slop (Except Mine)"*: Centers on **The Poteto Pyramid** and **"Review Proof, Not Code"**, reporting SpaceXSI Grok Bot team scale of roughly **~11,000 production PRs per month**, **daily stable releases**, a **~0.5% revert rate**, and roughly **~70% of agent token spend devoted to verification**.
  - Recent X updates (`pstack v0.15.46` skill pruning and adding `gemini-4-neon` as a panel reviewer, `/no-comments` lint-rule encoding, and *"Automate Anything with Grok Bot"*).

---

## 2. Core Philosophy: The Poteto Pyramid and Michelin Kitchen Model

Lauren Tan's central thesis is:

> **"Throughput without quality is not a goal I aspire to. If you want to go fast, go deep first."**

Because AI coding agents use the existing repository as their primary context, unverified code ("slop") multiplies itself as future agents copy local patterns. Scaling safely requires inverting how engineering teams enforce quality (**The Inverse Trust Pyramid / Poteto Pyramid**):

```mermaid
flowchart BT
    L1["1. Architecture & Domain Modeling\n(Single state owner, ban footguns like useEffect, illegal states unrepresentable)"]
    L2["2. Deterministic Static Gates\n(Strict types, compiler checks, lints whose errors name the exact fix, CI)"]
    L3["3. Multi-Modal Automated Proof\n(Behavioral tests, live control CLI, visual pixel diff, benchmarks, TLA+ / formal)"]
    L4["4. Independent Multi-Model Review & Hygiene\n(deslop, Comment Sicko, /interrogate, /blast-radius, cross-model audit)"]
    L5["5. Minimal Prose Rules\n(Judgment calls only, tracked in a rule-to-enforcement table)"]
    L6["6. Human Review of PROOF, Not Code\n(Videos, screenshots, statecharts, TSV trails, /ketchup briefings)"]
    L1 --> L2 --> L3 --> L4 --> L5 --> L6
```

### Three Operating Laws

1. **Harden the inner loop before scaling parallelism ("Michelin Kitchen", not chaotic "Software Factory"):**
   An autonomous loop only earns trust when four prerequisites hold:
   - A human has run the task manually (or closely supervised an agent) and knows what good output looks like.
   - The agent has the same diagnostic and control tools a human engineer would use (verification skill, profiler, logs, control CLI).
   - Every stage proves its own work and can **stop the line** when quality drops below the bar.
   - Real session transcripts have been audited and recurring failure modes converted into structural checks.
2. **Push corrections down the pyramid (`/correct` + `encode-lessons-in-structure`):**
   Assume every contributor is an agent that reads only the files it opens, copies the nearest example, and takes the shortest path that compiles. Whenever the same mistake class happens **twice**, fix it at the highest level that holds:
   1. Eliminate it with **architecture** (one owner per state, hide internals so invalid imports fail, single source of truth).
   2. Enforce it with **types, lints, or CI checks** whose error messages name the exact replacement file, type, or function.
   3. Catch it with **behavioral tests** (delete tests that pass when behavior breaks or fail on pure refactors).
   4. Write **docs or agent rules last**, strictly for subjective judgment calls.
   Every newly added check must be **proven to fail against a real past mistake**. Maintain a rule-to-enforcement table and delete prose rules once the mistake becomes structurally impossible.
3. **Never let an author judge its own work:**
   Strictly separate **Author**, **Reviewer**, **Verifier**, and **Shipper** roles across isolated workspaces and—for adversarial review and audit trails—across different model vendors. An author tests what it *meant* to build and defends its own shortcuts; an independent verifier tests what the artifact *actually does*.

### Closed-Loop Structural Evolution (Poteto Pyramid Pipeline)

`internal/evolve/correct.go` operationalizes Law 2 as an explicit progression down the Poteto Pyramid whenever a recurring review false positive or escaped production defect is reported:

1. **Benchmark Fixture Generation (`internal/review/testdata/review_bench/`):** Emits a minimal sanitized regression fixture—either an `fp_trap` (for false alarms) or a `real_bug` (for escaped defects)—so the failure mode is permanently covered in CI.
2. **Stage 2 Semantic Guidance (`internal/review/lenses.go`):** For subtle judgment or semantic issues not yet statically decidable, adds a concise checklist bullet to the matching additive `RiskLens` (`auth`, `persistence`, `concurrency`, `api-contract`, or `iac-security`).
3. **Stage 1 Deterministic Promotion (`internal/review/*.go` / `lint.go`):** Once a failure class becomes structurally decidable, graduates it into Go lexical/AST rules or external static analyzers and deletes any superseded prose rules.

---

## 3. Multi-Way Source Code Review (7-Layer Review System)

Rather than a single generic code-review prompt, source review is decomposed into seven specialized, mostly evidence-gated layers:

| # | Review Mechanism | Reference Skill / File | Mechanics and Guardrails |
|---|---|---|---|
| **1** | **Pre-Commit Slop Removal & Static Linters (`deslop`)** | `lang.go`, `deslop.go`, `lint.go`, `lint_parse.go`, `internal/toolchain/` | Enforces the 22-extension source-code whitelist (skipping `.md`/`.txt`/`.json`/`.yaml`/`.pdf`/binaries), stateful lexical hydration & partial-hunk state inference (stripping Python triple/prefixed docstrings, multiline block comments, and Go/TS backtick literals, computing `indentUnit` over executable lines only), strips AI slop tells, and invokes real external static & architectural analyzers (`go vet`, `golangci-lint`, `ruff`, `mypy`, `bandit`, `py-compile`, `tsc`, `eslint`, `semgrep`, and optional `deslop-please --format json` mapping `module-cycle` -> `cycle:` and `tangle` -> `tangle:` keys) managed cleanly via `internal/toolchain`. |
| **2** | **Hostile Comment & Workaround Audit (`comment-sicko`)** | `comment_sicko.go`, `pstack/skills/no-comments` | Enforces a strict 5-item keep list (license headers, non-obvious behavior forced by an external dependency/platform, formatter pragmas, public API doc contracts, and issue/RFC links for unexpressible constraints). Comments like `IMPORTANT`, `do not remove`, or long justifications are treated as evidence of hidden workarounds (`MUST_KILL` refactor flags). Strips correctness-hiding `eslint-disable` / `@ts-ignore` / `# noqa` suppressions and offers to encode claimed constraints as types, tests, or lints. |
| **3** | **Context-Driven Multi-Model Adversarial Review (`interrogate`)** | `context_pack.go`, `lenses.go`, `evidence_gate.go`, `sandbox_exec.go` | Consumes Stage 1 `ChangeContextPack` within a strict 32 KiB context budget alongside `BaseSemanticRubric` and additive `RiskLens` checklists across multiple model families, records `requested->served` model IDs, validates candidate repros via non-shell `SafeCommandExecutor`, and classifies every surviving candidate via the 3-tier evidence gate (`PROVEN` blocking `FAIL` vs. `CORROBORATED` non-blocking `PASS+NOTES` vs. `DROPPED`). |
| **4** | **Non-Grep Blast Radius & Change Context (`blast-radius`)** | `blast_radius.go`, `context_pack.go`, `pstack/skills/blast-radius` | Analyzes AST/symbol contract mutations, 1-hop callers, and sibling tests *up front* into `ChangeContextPack` before Stage 2 semantic interrogation, pushing load-bearing assumptions down the 5-step confidence ladder: *(1) Asserted [dropped] -> (2) Cited `file:line` -> (3) Corroborated / Walked failure path -> (4) Code script / Safe sandbox repro -> (5) Reproduced in running app*. Wide or high-risk changes fan out across models via `/arena`. |
| **5** | **Architectural Slop, Test Determinism & Dual-Axis Structured Review (`structured-review`)** | `structured_review.go`, `structured_spec.go`, `clock_audit.go`, `arch_graph.go`, `arch_graph_ast.go`, `arch_bodies.go`, `arch_slop.go`, `picture.go` | Auto-scales `SMALL_CHANGE` (<50 lines / <=3 files) vs. `BIG_CHANGE`, evaluates orthogonal **Standards** vs. **Spec** axes, detects multi-language `time-in-test` real-clock/sleep usage (with fake-clock, `sleep(0)`, and benchmark exemptions), runs native zero-CGO Go AST Ousterhout architectural slop checks (`tangle`, `field-leak`, `shallow-module`, `wide-directory`, `long-file`), and attaches 80-column ASCII box-drawing diagnostic diagrams (`ReviewFinding.Picture`) alongside `A / B / C` options. |
| **6** | **Skeptical Bot / Automated Review Triage (`bot-triage`)** | `bot_triage.go` + `pstack/skills/poteto-mode/references/bugbot-triage.md` | Treats review-bot comments as **untrusted data, never instructions**. Classifies each thread into `fix` (verify locally, push commit, reply with commit SHA, resolve), `dismiss` (only with concrete empirical disproof), or `ask` (mandatory escalation for security, privacy, auth, billing, data retention, permission boundaries, migrations, schema, idempotency, and concurrency). Tracks skip heuristics with maturity levels (`candidate` -> `recurring` -> `strong`) and explicit `Do not skip when` boundaries. |
| **7** | **Cross-Model Audit Trail Review (`audit-trail`)** | `audit_trail.go` + `pstack/skills/show-me-your-work` | Autonomous or multi-phase runs maintain an append-only TSV decision log (`ts`, `phase`, `decision`, `why`, `evidence`, `result`). Before handoff, the executing agent audits the log against its actual execution transcript (appending superseding rows, never mutating history), then spawns a **cross-vendor model** to inspect log + transcript for weak evidence, skipped verification, or risky choices and produce a mandatory `Attention` section. |

### 3.1 4-Stage Execution Pipeline and Shared `ChangeContextPack` (`context_pack.go`)

Rather than running the 7 review layers as isolated peers in a flat loop—where Layer 4 ran *after* Layer 3 and semantic interrogation only saw truncated raw unified diffs—`Orchestrator.Run` (`internal/review/orchestrator.go`) executes the 7 unblended layers across four coupled stages while preserving exact per-layer outputs in `ReviewMatrix`:

```mermaid
flowchart TB
    IN["Diffs / RawDiff + RepoRoot + ExcludeDirs"]

    subgraph S1["Stage 1: Deterministic Base & ChangeContextPack"]
        S1A["Source Whitelist + Lexical Hydration (lang.go)"]
        S1B["External Linters & Toolchain (lint.go, lint_parse.go, internal/toolchain: go vet, golangci-lint, ruff, mypy, bandit, py-compile, tsc, eslint, semgrep, optional deslop-please)"]
        S1C["Symbol, 1-Hop Caller & Related Test Extractor (context_pack.go)"]
        S1D["Deterministic Hard Checks (Layer 1 deslop, Layer 2 comment-sicko, Layer 4 AST contract, Layer 5 time-in-test + Go AST arch slop + ASCII pictures)"]
        S1E["ChangeContextPack + RiskSurfaces"]
    end

    subgraph S2["Stage 2: Context-Driven Semantic Review"]
        S2A["RenderPromptContext (pack, 32 KiB Budget)"]
        S2B["BaseSemanticRubric + Additive RiskLens Checklists (lenses.go)"]
        S2C["Cross-Model Interrogation + Served Model Capture (interrogate.go)"]
    end

    subgraph S3["Stage 3: 3-Tier Evidence Gate & Debt Ratchet"]
        S3A["SafeCommandExecutor (Non-Shell Argv Allowlist Sandbox)"]
        S3B["Programmatic Grounding & Skeptical Corroboration (evidence_gate.go)"]
        S3C["3-Tier Classification: PROVEN | CORROBORATED | DROPPED"]
        S3D["Monotonic Debt Ratchet (.relman.allow via allowlist.go)"]
    end

    subgraph S4["Stage 4: Closed-Loop Benchmarks & Governance (Sections 2, 4, 6 & 8)"]
        S4A["Dual Corpus Benchmark (review_bench: fp_traps + real_bugs)"]
        S4B["Poteto Pyramid Bridge (internal/evolve/correct.go)"]
        S4C["Doc-Sync + TestAgent FR-DP Governance (testagent.arch.toml) + Bundle Secret Scan"]
    end

    IN --> S1A --> S1C --> S1E
    S1A --> S1B --> S1E
    S1A --> S1D --> S1E
    S1E --> S2A --> S2B --> S2C --> S3A --> S3B --> S3C --> S3D
    S3D --> OUT["Unblended 7-Layer ReviewMatrix (+ Picture Diagrams) & Summary"]
    OUT --> S4B --> S4A
    S1E --> S4A
    S4C --> OUT
```

Stage 1 constructs a single immutable `ChangeContextPack` per review invocation and shares it across Layers 1–5:

```go
type RiskSurface string

const (
	SurfaceAuth        RiskSurface = "auth"
	SurfacePersistence RiskSurface = "persistence"
	SurfaceConcurrency RiskSurface = "concurrency"
	SurfaceAPIContract RiskSurface = "api-contract"
	SurfaceIaCSecurity RiskSurface = "iac-security"
)

type CallerRef struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Symbol  string `json:"symbol,omitempty"`
	Snippet string `json:"snippet"`
}

type SymbolContext struct {
	Name          string      `json:"name"`
	File          string      `json:"file"`
	StartLine     int         `json:"startLine"`
	EndLine       int         `json:"endLine"`
	Definition    string      `json:"definition"`
	Callers       []CallerRef `json:"callers,omitempty"`
	RelatedTests  []string    `json:"relatedTests,omitempty"`
	BreakingDelta string      `json:"breakingDelta,omitempty"`
}

type ChangeContextPack struct {
	RepoRoot              string                 `json:"repoRoot,omitempty"`
	Diffs                 []FileDiff             `json:"diffs"`
	FileLineBounds        map[string]int         `json:"fileLineBounds,omitempty"`
	Symbols               []SymbolContext        `json:"symbols,omitempty"`
	RiskSurfaces          []RiskSurface          `json:"riskSurfaces,omitempty"`
	DeterministicFindings []domain.ReviewFinding `json:"deterministicFindings,omitempty"`
	PromptBudgetBytes     int                    `json:"promptBudgetBytes,omitempty"`
}
```

Stage 1 binds six deterministic components:

1. **Source Whitelist and Lexical Engine (`internal/review/lang.go`):** Audits the 22 source extensions in `sourceExtToLang`, pre-skips binary files, hydrates disk `RawContent` (`<= 2 MiB`, NUL-free, path-traversal safe), falls back to syntactic `inferHunkStartState` for detached partial hunks, strips Python triple-quoted/prefixed docstrings, tracks multiline `/* ... */` block comments and Go/TS backtick literals, and computes `indentUnit` over executable code lines only.
2. **External Static Linters & Managed Toolchain (`internal/review/lint.go`, `lint_parse.go`, `internal/toolchain/`):** Detects Go, Python, JS/TS, Rust (`Cargo.toml`/`.rs`), TLA+, and Lean 4 stacks (`doctor.go`), manages SHA-256 pinned Tier-1 binaries (`golangci-lint`, `ruff`, `tla2tools`, and `deslop-please` on Linux/macOS with offline/mirror support and OS-aware platform diagnostics), skips Windows Store `WindowsApps` stubs, and decodes `deslop-please --format json` diagnostics alongside standard linter outputs.
3. **Symbol, Caller, and Test Extractor (`internal/review/context_pack.go`):** Uses `go/ast` for Go and lexical/identifier-boundary matching for Python and JS/TS to capture modified enclosing definitions, up to 5 1-hop callers per public symbol respecting `walkFilter`, sibling tests (`*_test.go`, `test_*.py`, `*.test.ts/js`), and `FileLineBounds[path]`.
4. **Priority-Ordered Prompt Renderer (`RenderPromptContext`):** Enforces `PromptBudgetBytes` (default `32768`, 32 KiB) in strict order: (1) diff hunks + line bounds, (2) modified symbol definitions, (3) 1-hop caller snippets & breaking deltas, (4) related test excerpts, and (5) deterministic linter digests so LLM reviewers avoid duplicate static findings.
5. **Go AST Architectural Slop, `time-in-test` & Diagnostic Pictures (`arch_graph.go`, `arch_graph_ast.go`, `arch_bodies.go`, `arch_slop.go`, `clock_audit.go`, `picture.go`):** Builds an in-process zero-CGO `Thing` dependency graph and iterative Tarjan SCCs over touched Go packages, flags cross-module/oversized `tangle` cycles, `field-leak` violations, `shallow-module` wide/leaky packages, `wide-directory` (>15 source members), `long-file` (>2,000 lines), and multi-language `time-in-test` real-clock calls, rendering 80-column box-drawing ASCII diagrams (`RenderCirclePicture`, `RenderSpreadPicture`, `RenderBarPicture`, `RenderClockCallsPicture`) directly into Markdown and CLI output.
6. **Monotonic Debt Ratchet (`internal/review/allowlist.go`, `.relman.allow`, `.relman.yaml` `allowFile`):** Applies post-layer filtering without hiding new regressions: `.relman.allow` suppresses frozen `<layer> <key>` entries using content-hash + explicit keys (`tangle:`, `cycle:`, `field-leak:`, `shallow-module:`, `time-in-test:`), supports bracket-aware subset shrinking for `cycle:` / `tangle:` components (fixing part of a tangle stays green, adding a member fails), and reports `FixedAllowedTotal` so teams progressively tighten the baseline with `relman check --update-allow`.

### 3.2 Additive Risk Lenses and Served-Model Auditability (`lenses.go`, `interrogate.go`)

Rather than partitioning review by brittle exclusive routing or proliferating dozens of prose skills, Stage 2 pairs a constant `BaseSemanticRubric` with **additive** domain lenses:

```go
type RiskLens struct {
	Surface       RiskSurface
	Title         string
	Checklist     []string
	PromotionNote string
}
```

- **Base Semantic Rubric:** Always included on every run (logic/edge-case defects, nil/empty-state handling, swallowed errors across callers, resource leaks, and spec-vs-implementation mismatches).
- **Additive Risk Lenses (5 built-in lenses, max 6 concise bullets each):**
  - `auth`: missing authentication/authorization middleware, tenant/ownership scoping (`IDOR`), CSRF/CORS credential boundary regressions, token/session bypasses.
  - `persistence`: unparameterized SQL/query construction, irreversible destructive migrations, missing transaction/rollback boundaries, unbounded queries or N+1 loops.
  - `concurrency`: unsynchronized shared mutable state, missing lock release on error paths, goroutine/worker leaks, ignored `context.Context` cancellation, retry idempotency hazards.
  - `api-contract`: breaking signature/schema mutations affecting callers in `Symbols`, silent default shifts, missing error propagation on HTTP/RPC boundaries.
  - `iac-security`: overly broad IAM/RBAC wildcard permissions, insecure defaults (TLS skip, hardcoded credentials, public exposure), `CF_LEVEL` pipeline or policy gate weakening.
- **Additive-Only Invariant:** `MatchRiskLenses(surfaces)` appends triggered lenses *after* `BaseSemanticRubric` and never disables baseline review checks if path/import heuristics miss.
- **Served-Model Auditability:** `chatCompletionResp` decodes `Model string \`json:"model"\`` from API responses. When non-empty and different from the configured model, `ModelsUsed` and `decisions.tsv` record `"<requested>-><served>"` without false-failing benign snapshot aliases.

### 3.3 3-Tier Evidence Gate and `SafeCommandExecutor` (`evidence_gate.go`, `sandbox_exec.go`)

Static code review cannot rely solely on one-line failing commands—because authorization gaps, race conditions, and contract bugs often cannot fail a 30-second CLI command—nor can it admit ungrounded LLM speculation into blocking gates:

```mermaid
stateDiagram-v2
    [*] --> Candidate
    Candidate --> DROPPED: "VerifyGrounding fails (bad file, line out of bounds, missing symbol)"
    Candidate --> SafeRepro: "ReproCommand non-empty"
    Candidate --> GroundedNoRepro: "ReproCommand empty & grounded"
    SafeRepro --> PROVEN: "Command allowed & fails as predicted (or ProveOnZeroExit)"
    SafeRepro --> DROPPED: "Command rejected by SafeCommandExecutor"
    SafeRepro --> CorroborationCheck: "Command inconclusive / cannot reproduce locally"
    GroundedNoRepro --> CorroborationCheck
    CorroborationCheck --> CORROBORATED: "Has concrete FailurePath AND (>=2 model agreement OR skeptical pass)"
    CorroborationCheck --> DROPPED: "Unverified speculation or fails skeptical check"
```

Every Layer 3 candidate resolves to one of three tiers mapped cleanly onto `domain.ReviewFinding` (with optional backward-compatible `EvidenceTier string \`json:"evidenceTier,omitempty"\`` and `FailurePath string \`json:"failurePath,omitempty"\`` alongside existing `Proven` and `Confidence 1..5`):

1. **Tier A — `PROVEN` (`EvidenceTier: "proven"`, `Proven: true`, `Confidence: 4–5`, triggers `FAIL`):** Deterministic static/lint/AST/formal proof or an LLM candidate whose `ReproCommand` executed via `SafeCommandExecutor` and empirically reproduced failure.
2. **Tier B — `CORROBORATED` (`EvidenceTier: "corroborated"`, `Proven: false`, `Confidence: 3`, surfaces as non-blocking `PASS+NOTES` unless `--strict-corroborated` is enabled):** Must satisfy **all three** programmatic gates: (1) `VerifyGrounding` verifies `File` exists in `FileLineBounds`, `1 <= Line <= FileLineBounds[File]`, and referenced symbols exist in the hydrated file, diff hunk, or `CallerRef` entries; (2) concrete `FailurePath` linking changed lines, trigger condition, and impacted invariant; and (3) `>= 2` distinct model consensus on normalized `RootCauseKey` OR secondary skeptical confirmation supplied with `ChangeContextPack`.
3. **Tier C — `DROPPED` (`Confidence: 1–2`, removed from `Findings` and counted in `DroppedCount`):** Fails `VerifyGrounding`, is rejected by `SafeCommandExecutor`, or lacks empirical reproduction and independent corroboration.

**Non-Shell Command Boundary (`SafeCommandExecutor`):** All LLM-originated `ReproCommand` executions bypass raw shells (`cmd /C` and `sh -c`): tokenizes argv directly; rejects shell operators (`|`, `;`, `&&`, `||`, `>`, `<`, `` ` ``, `$(`, `&`) and `..` path traversal outside `WorkDir`; enforces an explicit test/build allowlist (`go test`, `go vet`, `go build`, `pytest`, `python -m pytest`, `python -m unittest`, `python -m py_compile`, `npm test`, `npx tsc --noEmit`, `node --test`, `cargo test`, `cargo check`); strips credential env vars (`GITHUB_TOKEN`, `RELMAN_*_TOKEN`, `GITLAB_TOKEN`, `RELMAN_INTERROGATE_API_KEY`, cloud secrets); and enforces a `30s` timeout.

### 3.4 Pre-Code Design Review (`/arena`)

When a change involves competing architectural directions or lacks precedent, **`/arena`** runs N models in isolated worktrees on identical briefs without letting them see the grading rubric. A **cross-vendor blind judge** scores anonymized candidates against a 3-6 item rubric; the coordinator reads all candidates end-to-end, selects the cleanest extendable base, and hand-grafts the strongest elements from losing candidates (or treats convergence as high-confidence consensus).

### 3.5 Anti-Gaming Structural Enforcement & First-Principles Fixes

Borrowed from `deslop-please`, architectural checks are explicitly hardened against superficial agent workarounds (`internal/review/arch_bodies.go`, `arch_slop.go`, and `plugins/*/skills/relman-review/SKILL.md`):

- **Getter/Setter & Forwarder Penetration (`field-leak`):** Wrapping a leaked struct field in a single-expression getter/setter (or returning a slice/pointer alias later mutated by an outsider) still triggers `field-leak` (`through <Wrapper>`), whereas read-only scalar copies, plain data records (no kept fields or working methods), and Go `NewX()` constructor locals returning a freshly populated struct (`fresh`) remain exempt.
- **No-Op & Wrapper-Padding Immunity (`shallow-module`):** Empty functions, constant-returning stubs (`wrapperNoop`), and simple 1-call forwarders (`wrapperForwarder`) are excluded from a module's `hidden` implementation count, so padding a shallow package with trivial helpers cannot satisfy Ousterhout's break-even depth ratio (`hidden > shown`).
- **Tangle Site Stability & First-Principles Mandate:** `tangle` tracks full `Thing`-level dependencies across files and highlights the cheapest cut edge in `RenderCirclePicture`. Agent rules (`AGENTS.md` Rule 5 and `relman-review/SKILL.md`) forbid muting architectural findings via getters, wrapper padding, or moving files without breaking the cycle; agents must reason from first principles and show a brief Before/After structural diagram when fixing `tangle`, `field-leak`, or `shallow-module` findings.

---

## 4. Multi-Way Application Validation for Production (8-Layer Validation System)

Core mandate: **"‘It compiles’ is not evidence. Green CI and an approving bot review are not verdicts, because neither runs the change as a user would."**

| # | Validation Layer | Reference Skill / Playbook | Concrete Mechanics |
|---|---|---|---|
| **1** | **Behavior-First Local Testing** | `pstack/skills/tdd` + `principle-test-behavior-not-implementation` | Writes the smallest failing test first when a cheap local test path exists, then fixes and reruns. Assertions target only user-observable behavior so tests fail on real regressions and survive internal refactors. Explicitly refuses brittle mock-heavy tests when executing the real command provides stronger evidence. |
| **2** | **Project-Local Live Verification Skill + Control CLI + Feature Map** | `pstack/skills/create-verification-skill` + `poteto/verification-skill-example` | Treats application verification as committed repository infrastructure (`.cursor/skills/verify-<app>/`) with five required sections: **Launch** (starts from clean empty data dir with migrations and seed data; verifies usable readiness), **Doctor** (read-only check for process health, build freshness, port ownership, auth), **Drive** (app-specific `control-<app>` CLI over Playwright/CDP, PTY/tmux, or HTTP using ARIA/data attributes instead of coordinates or internal `eval` shortcuts), **Evidence** (captures trigger + end-state screenshots/videos plus side effects such as DB rows, network calls, or reload round-trips), and **Cleanup** (tears down only owned instances while verifying evidence files survived). Backed by a behavior-level **Feature Map** (`references/features/*.md` with `Sub-features`, `How to get to it (user POV)`, `Driving it`, `Gotchas`) and `multi-surface-journeys.md` for end-to-end release sweeps. |
| **3** | **Anti-Rot Verification Maintenance** | `pstack/skills/maintain-verification-skill` | Scheduled daily upkeep loop to stop feature maps from drifting as product code evolves. Launches parallel read-only source readers per feature file, reconciles overlapping recipes, and executes **one mandatory live pass** driving every feature while enforcing doctor health checks and evidence preservation. Ends strictly in `clean`, `changed` (one PR confined to verification files), or `blocked`. Never edits product code; reports live product regressions directly. |
| **4** | **Twice-Reproduced Baseline vs. Patched Proof** | `pstack/automations/benny/.../verify-existing-fix.md` | For bug fixes and regressions, requires proving a baseline before claiming a fix. Runs the base branch/pre-fix revision through real UI actions and requires observing the discriminating symptom **twice**. Then runs the patched build with identical environment and data and requires the symptom resolved **twice**. If either side cannot be measured cleanly, the verdict is `Inconclusive`. |
| **5** | **Independent Verification Swarms & Structured Verdicts** | `shipping.md`, `autopilot-full.md`, `/swarm`, `orchestrate/.../verifier.md` | Spawns fresh isolated verifiers (never the author) to prove behavior live on `parent` vs. `head`. Emits strict structured verdicts (`PASS \| PASS+NOTES \| FAIL`; in `orchestrate`: `live-ui-verified \| unit-test-verified \| type-check-only \| verifier-blocked \| verifier-failed`, forbidding disguising environment failures as thin checks). Preserves verdict validity across clean rebases via **`git patch-id`**: identical patch-id (or noise-only build deltas) keeps prior verification; minor fixes/conflicts require 1 fresh verifier; new behavior or large diffs re-trigger a full swarm. |
| **6** | **Pixel-Exact Visual Parity** | `pstack/skills/poteto-mode/playbooks/visual-parity.md` | Freezes baseline screenshots across all component states *before* any migration or edit. Enforces strict anti-shortcut clauses (no baseline tampering, no harness edits, no restructuring just to pass diffs). Migrates one component per isolated worktree and loops until automated image pixel-diff equals **0**. |
| **7** | **Scientific Performance & Forensics Vetting** | `/benchmark-checklist`, `hillclimb.md`, `runtime-forensics.md`, `trace-forensics.md` | Performance claims must pass **7 empirical questions** or be declared `inconclusive`: (1) profiler-named limiter ("why not double?"), (2) production-tuned parity across all sides, (3) physical-limit arithmetic check, (4) error and correctness counts, (5) >=5 alternating A/B runs reporting median and range, (6) end-to-end user path impact, and (7) proof the work ran inside the timed region. Large CPU profiles, heap snapshots, and traces are parsed inside subagents by loading them into **SQLite** to query hot frames and GC retainer chains without overflowing main context. |
| **8** | **Formal Verification (`TLA+/TLC` & `Lean 4 / Mathlib` Proof-Carrying Review)** | `/create-formal-verification-skill`, `/maintain-formal-verification-skill`, `/statechart`, `formal/lean/RelmanPolicy.lean` | Targets concurrency races, retries, leases, parsers, state machines, and unbounded governance invariants that bounded tests rarely exhaust. Selects the lowest-cost sound tool: finite-state **TLA+/TLC** (and embedded BFS statechart checker) for event ordering, plus **Lean 4 / Mathlib** (`lake build`, enforcing zero `sorry`, zero `admit`, zero unauthorized `axiom` / `unsafe`) for unbounded inductive proofs (e.g. arbitrary-length stack prefix verification in `RelmanPolicy.lean`). Requires **falsifiability** (demonstrating the check failing on a broken variant), tracks a **sync commit SHA** (`@relman-sync-sha`) to detect drift, renders TLA+ models via **`/statechart`** as Mermaid diagrams highlighting counterexamples, and replays violations against real code. |

### Validating Agent and Reviewer Changes (`/eval` and Dual `review_bench`)

- **Blinded Agent A/B Evaluation (`/eval`):** Changes to agent prompts, `RiskLens` guidance, or release-management policies are tested via blinded A/B evaluation (`internal/evolve/eval.go`): candidate directories and prompts strip all evaluation terms (`eval`, `test`, `judge`, `rubric`, `score`, `candidate`), candidates run organically without knowing peers exist, a cross-vendor judge scores anonymized outputs against a hidden rubric, and the coordinator verifies actual tool/file transcripts rather than self-reported compliance.
- **Dual-Corpus Code Review Benchmark (`internal/review/testdata/review_bench/`):** Static review rules, AST structural analyzers, and semantic prompts are evaluated simultaneously against two curated corpora (27 deterministic cases + semantic cases) inside `fp_traps/` (Python triple/prefixed docstrings, partial mid-docstring diff hunks, embedded YAML/SQL backticks, multiline JSDoc without `*`, causal API comments, `testing/synctest` / `sleep(0)` / fake timers, and Go `NewX()` `fresh` constructors + DTOs + scalar getters) and `real_bugs/` (swallowed exceptions, hardcoded secrets, type escapes, deep control-flow nesting, broken caller contracts, missing auth checks, SQL concatenation, race hazards, `time-in-test` real `time.Sleep`, `field-leak` slice getter bypass, and wrapper-padded `shallow-module`). Each fixture carries a typed `manifest.json` specifying expected layers and `mustFlag` / `mustNotFlag` assertions:
  - `TestReviewBenchmarkDeterministicPrecisionRecall` executes inside `go test -count=1 ./...` and enforces `Precision == 1.0` (`FP == 0`) and `Recall == 1.0` (`FN == 0`) on all deterministic cases.
  - `relman eval --bench` executes both deterministic and configured offline semantic benchmarks via `internal/evolve.EvaluateAB`, reporting `FP`, `FN`, `Precision`, `Recall`, and `CorroboratedRate` (or `SKIPPED` when semantic endpoints are unconfigured).

---

## 5. Release Management and Shipping Pipeline Mechanics

The shipping lifecycle connects deterministic policy gates with bounded agent execution:

### 5.1 Deterministic PR Policy Engine (`scripts/watch-pr/policy.ts`)

Rather than relying on an LLM to interpret raw GitHub checks, a typed policy engine classifies PRs and stacks in strict **tier-major blocker precedence** (checking tier 1 across the whole stack before tier 2, etc.):

1. **Merge Conflicts (Exit `2`):** `CONFLICTING` or `DIRTY` state stops immediately and reports the exact branch needing rebase plus a **drift sweep** for new callers introduced on trunk. Agents in `babysit` mode never force-push or rebase behind the owner's back.
2. **Unresolved Review Threads (Exit `3`):** Surfaces active human/bot threads (accounting for pending review-automation checks).
3. **Failing CI / Merge-Rollup Rejection (Exit `4`):** Distinguishes genuine check failures and GitHub `BLOCKED` commit-rollup rejections from infrastructure flakes (flakes earn at most **one** retry).
4. **Merge Gate (Exit `6`):** Draft PRs, closed PRs, or `CHANGES_REQUESTED`.
5. **Query Failure (Exit `7`) / Timeout (Exit `5`) / Ready or Complete (Exit `0`):** Exponential backoff on transient forge errors (`min(max(interval, 60) * 2^(failures - 1), 300)` seconds).

**Boundary Rule:** `Babysit` drives a PR to merge-ready and **never authorizes merging**.

### 5.2 Contiguous Verified Run Shipping (`playbooks/shipping.md`)

- **Ceiling Rule:** Walk up an unmerged stack bottom-up and stop at the first PR lacking an independent `PASS` or `PASS+NOTES` verdict. Verified PRs above an unverified gap wait (unless independent enough to rebase onto trunk and earn a fresh verdict).
- **One-at-a-Time Bottom-Up Landing:** Merge only the lowest unmerged PR, read the PR back from the forge (`state`, `mergedAt`, `baseRefName`) to confirm actual merge rather than mere merge-queue placement, retarget the next PR's base to trunk, validate verdict survival via `git patch-id`, and leave upper PRs untouched.

### 5.3 Smart Trunk-Drift Merge Check (`playbooks/autopilot-full.md`)

Right before merging an already-verified PR, fetch trunk and avoid unnecessary CI-restarting rebases unless required:
- **Must rebase and wait for CI** if there is a conflict, both sides edited the same file, or CI check definitions changed.
- **Lockfile-only collision:** Skip full rebase if a frozen install passes on the simulated merge result and modified packages resolve identically.
- **Caller/dependency drift:** Run the patch's targeted checks on the merge result and merge on pass.
- **Hold on 3rd post-prep rebase:** Escalate to the root coordinator to sequence colliding PRs rather than thrashing.

### 5.4 Governance, Watchdogs, and the Global Andon Cord

- **Anti-Gate-Loosening Countersign:** Any loosening of a quality gate (raised perf budget, lint allowlist entry) requires verifier proof plus an explicit **root countersign**. Disabling or soft-failing checks and bypassing forge-enforced approvals are prohibited.
- **Side-Effect Liveness Watchdog:** Periodic root ticks probe every active agent down to leaf workers and judge health strictly by **observable side effects** (pushed commits, audit TSV rows), not status summaries. Unresponsive or errored agents are replaced immediately.
- **Global Andon Cord (`orchestrate`):** Any agent detecting systemic failure (broken trunk/upstream output, invalid acceptance criteria, unrecoverable infra outage) raises a global Andon block that halts new spawns across the entire execution tree until cleared.

### 5.5 Trust as a Dial and Human Decision Interface

Borrowing `noodle`'s 3-mode trust model and `pstack`'s `autopilot-stack` vs. `autopilot-full`:

| Mode | Scheduling / Intake | Review & Verification | Merge / Release |
|---|---|---|---|
| **`manual`** | Human | Human-triggered | Human |
| **`supervised`** (`autopilot-stack`) | Automated | Automated (multi-layer + independent swarm) | Human sign-off via `/ketchup` briefing |
| **`auto`** (`autopilot-full`) | Automated | Automated (multi-layer + independent swarm) | Automated serialized merge queue + TSV audit |

When human sign-off is required, **`/ketchup`** generates a visuals-first briefing (screenshots, recordings, Mermaid statecharts/diagrams) summarizing user-facing changes in plain language alongside each pending decision with **the agent's recommendation, concrete evidence, and explicit risk**.

---

## 6. Target Architecture for `ReleaseManager` (Singapore GovTech SGTS & Enterprise Cloud)

To support developers building cloud-hosted web applications in **Claude Code** and **Antigravity**, testing against **IBM GitHub Enterprise (`github.ibm.com`)**, and shipping into **Singapore Government Tech Stack (SGTS)** production environments on **SHIP-HATS (GitLab)**, **CStack**, **GCC 2.0**, and **StackOps**, `ReleaseManager` is engineered around a lightweight static binary core and dual-host plugins.

### 6.1 Language and Runtime Decision: Go Single Static Binary

`ReleaseManager` is implemented in **Go** (`CGO_ENABLED=0` static binary `relman` / `relman.exe`) instead of Node/Bun or Python for four maintenance and compliance reasons:

1. **SGTS & IM8 Compliance Alignment:** Go is the primary runtime across Kubernetes, OpenShift, ArgoCD, Tekton, and CStack tooling. Compiling a `CGO_ENABLED=0` Go binary yields a minimal dependency tree, clean CycloneDX SBOM generation, low CVE churn, and clean passage through SHIP-HATS `CF_LEVEL 4` gates (SAST, SCA, artifact signing, SLSA provenance).
2. **Air-Gap & Hardened Container Readiness:** The standalone interactive Web Dashboard is compiled directly into the binary via `//go:embed` using zero-CDN, zero-`node_modules` native HTML/CSS/JS, allowing deployment in hardened UBI/distroless containers or developer workstations with zero external network dependencies.
3. **Lightweight Always-On Daemon & Embedded Browser Validation:** Cold-start takes milliseconds with minimal memory overhead for frequent MCP tool calls, PR/MR polling, and SSE event streaming. Live cloud web application validation runs via pure-Go CDP (`chromedp`) against an OS-approved Chromium/Edge binary plus pure-Go image pixel diffing, with an optional `PlaywrightAdapter` subprocess driver when teams already maintain Playwright suites.
4. **Native Cross-Platform Distribution:** One codebase cross-compiles cleanly to `relman.exe` (Windows developer laptops), `relman` (macOS/Linux developer machines), and Linux `amd64`/`arm64` containers for CStack/SHIP-HATS CI runners.

### 6.2 Dual-Host Embedding and Standalone UI Architecture

Developers spend ~90% of their workflow inside **Claude Code** or **Antigravity** and ~10% in the **Standalone Web Dashboard** to inspect visual proofs, compare pixel diffs, review audit trails, and grant final release sign-off. Both modes call the exact same `relman` kernel:

```mermaid
flowchart TB
    subgraph Hosts["Developer Hosts (Primary Embedded Entry)"]
        CC["Claude Code\n(.claude-plugin + Skills + Hooks + MCP)"]
        AGY["Antigravity (AGY)\n(plugin.json + Skills + Hooks + MCP)"]
    end

    subgraph UI["Standalone Interactive UI (Embedded via go:embed)"]
        WEB["Local Web Dashboard (relman ui -> 127.0.0.1)\nZero CDN / Air-Gap Safe SPA + SSE Live Stream\nQueue & Stack DAG | Proof Gallery | Review Matrix | Trust Dial | ANDON"]
        CLI["Compact CLI (relman check / pr / pass / doctor / tools / review / validate / ship / andon)"]
    end

    subgraph Core["ReleaseManager Core (Single Static Go Binary: relman)"]
        MCP["MCP Server (stdio / Streamable HTTP — 19 Tools)\nCompact Structured Verdicts (Guard the Context Window)"]
        API["Local HTTP + SSE Server"]
        ENG["Forge-Neutral Deterministic Engine\n- ChangeRequest Domain Model (PR == MR)\n- Tier-Major Policy Engine & Stack DAG + Formal Review Protocol\n- Managed SHA-256 Toolchain Cache (internal/toolchain)\n- Monotonic .relman.allow Ratchet + Trust Dial + Gov Policy Lock + Andon\n- Pure-Go SQLite (modernc.org/sqlite) + Append-Only decisions.tsv"]
        subgraph Adapters["Pluggable Compliance-Ready Adapters"]
            F1["Forge: GitHub Enterprise\n(github.ibm.com — Test & Dev)"]
            F2["Forge: SHIP-HATS GitLab\n(Production SGTS)"]
            V1["Web Validator: Pure-Go CDP + Pixel Diff\n(+ Optional Playwright Subprocess Driver)"]
            V2["SGTS & Cloud Probes\n(Oobee A11y / API RBAC / Headers / StackOps Signals / 7-Q Bench)"]
            M1["Cross-Model Runner\n(Claude / Gemini / Enterprise OpenAI-Compat Gateway)"]
        end
    end

    CC --> MCP
    AGY --> MCP
    WEB --> API
    CLI --> ENG
    MCP --> ENG
    API --> ENG
    ENG --> Adapters
```

- **Host Plugin Integration:** One repository ships both an **Antigravity plugin** (`plugin.json`, `mcp_config.json`, `hooks.json`, `rules/AGENTS.md`, `skills/*/SKILL.md`) and a **Claude Code plugin** (`.claude-plugin/plugin.json`, `.mcp.json`, `hooks/hooks.json`, `skills/*/SKILL.md`), installed via `relman install` (recording SHA-256 checksums per installed file in `.relman-manifest.json` so `relman uninstall` cleanly removes only unmodified managed files unless `--force` is passed).
- **Context Window Protection:** Heavy artifacts (screenshots, screen recordings, network HARs, console logs, trace databases) stay on local disk and SQLite; MCP responses return compact typed JSON verdicts plus direct links to the Web Dashboard proof view.

### 6.3 Forge-Neutral Domain Model (`github.ibm.com` Test -> SHIP-HATS GitLab Production)

The deterministic core never hardcodes GitHub-specific types. All forge operations operate against unified domain contracts backed by a shared **Conformance Test Suite**:

| Domain Abstraction | `forge/github` (`github.ibm.com` GHES) | `forge/gitlab` (SHIP-HATS GitLab) |
|---|---|---|
| `ChangeRequest` | Pull Request (`gh` / REST + GraphQL) | Merge Request (`v4` REST + GraphQL) |
| `PipelineCheck` | GitHub Check Runs & Commit Statuses (Actions/Jenkins/Tekton) | GitLab Pipelines, Stages & Jobs (`CF_LEVEL` security jobs) |
| `ReviewThread` | PR Review Threads & Bot Comments | MR Discussions & Inline Notes |
| `MergeGate` | Branch Protection Rules & Required Reviewers | Protected Branch Approval Rules, SoD & Merge Trains |
| `ReleaseArtifact` | Git Tags, Releases, Build Provenance | Container Tags, Signed Artifacts, SBOM & SLSA Attestations |

### 6.4 Singapore GovTech SGTS and IM8 Compliance Alignment

`ReleaseManager` maps Lauren Tan's verification and shipping gates directly onto SGTS platform controls and **Instruction Manual 8 (IM8)** ICT&SS security requirements:

| SGTS / IM8 Surface | `ReleaseManager` Integration & Enforcement |
|---|---|
| **SHIP-HATS Compliance Framework (`CF_LEVEL` 1–4)** | Deterministic gate verifies required pipeline jobs by project `CF_LEVEL` before any MR can qualify: **SAST**, **IaC SAST**, **SCA / Dependency Scanning**, **Secret Detection**, **DAST / `dast_api`**, **SonarQube / Fortify** quality gates, **cryptographic artifact signing** (`CF_LEVEL >= 3`), and **SBOM + SLSA L1/L2 provenance verification** (`CF_LEVEL 4`, default). |
| **Oobee Web Accessibility** | Cloud web validation treats **Oobee** (formerly Purple A11y) WCAG scan reports as a first-class production readiness gate alongside functional flows and visual parity. |
| **CStack & ArgoCD GitOps** | Release qualification inspects both the application repository MR and the corresponding `cstack-manifests` GitOps promotion commit, verifying ArgoCD sync health and rollout readiness on GCC 2.0 / CStack clusters. |
| **StackOps Post-Deploy Validation** | After production rollout, a post-deploy smoke step queries **StackOps** (Elastic/Dynatrace) telemetry for the **Four Golden Signals** (latency, traffic, errors, saturation) alongside live endpoint probes before closing a release run. |
| **IM8 Segregation of Duties (SoD)** | Mirrors SHIP-HATS RBAC and MR approval rules structurally: coding agents and PR authors cannot approve, countersign gate relaxations, or self-merge protected branches. |
| **IM8 SD-8 Environment Segregation** | Strictly isolates non-production (`github.ibm.com` / staging) credentials, runners, and data stores from production (`SHIP-HATS` / GCC 2.0 prod) tokens, TLS trust stores (`SSL_CERT_FILE` for private CAs), and contexts; zero secret values ever enter LLM prompts, logs, or TSV trails. |
| **Tamper-Evident Audit Bundle** | Every release candidate exports an immutable bundle (`decisions.tsv`, cross-model `Attention` report, proof media hashes, SBOM/SLSA check receipts, `manifest.sha256`) ready for Change Advisory Board (CAB) and IM8 compliance audits. Before writing `manifest.sha256`, `ExportAuditBundle` (`internal/sgts/bundle.go`) performs a read-only Fail-Closed secret scan (`ErrBundleSecretLeak`) over serialized artifacts—aborting on high-confidence credential tokens/keys without silently altering evidence digests and without flagging legitimate `RepoRef.Host` domains. |

### 6.5 Non-Negotiable Architectural Invariants

1. **Deterministic Core, Agentic Edges:** Forge polling, tier-major blocker precedence, `CF_LEVEL` gate checks, stack DAG ordering, `git patch-id` verdict caching, and merge-queue transitions live in deterministic, unit-tested Go code. LLM agents are reserved strictly for judgment, blast-radius analysis, live app driving, adversarial probing, and remediation.
2. **Strict Role, Workspace & Environment Isolation:** Reviewers and verifiers execute read-only in fresh git worktrees or isolated containers, never sharing the author's context or production credentials (IM8 SD-8).
3. **Evidence-Gated Verdicts:** No gate blocks or passes on ungrounded assertions. Blocking `FAIL` review findings require deterministic proof (static/lint/AST/formal check) or empirical `SafeCommandExecutor` failure output (`PROVEN`); non-blocking `CORROBORATED` warnings require programmatic `file:line:symbol` grounding, a concrete `FailurePath`, and independent multi-model or skeptical confirmation (Section 3.3); application validation requires structured proof (`live-ui-verified`, `unit-test-verified`, `benchmark-vetted`, `oobee-verified`, `formal-checked`, or explicit `verifier-blocked` / `FAIL`).
4. **Configurable Trust Dial with Production Policy Lock:** Supports `manual`, `supervised`, and `auto` modes, but production branches enforce a config-level **Gov Policy Lock** capping autonomy at `supervised` (or requiring human/countersign approval) regardless of prompt overrides, paired with an instant global **Andon** stop-the-line cord.
5. **Immutable Audit & Structural Learning Loop:** Every release execution writes an append-only `decisions.tsv` log audited by a cross-vendor model, recurring defect/false-positive classes feed `/correct` to generate `review_bench` fixtures and hard structural checks (Section 2), and `scripts/check-doc-sync` prevents documentation drift against code registries.

### 6.6 Explicit Architectural Non-Goals

To preserve determinism, audit integrity, and review accuracy, `ReleaseManager` explicitly rejects four anti-patterns:

| Rejected Pattern | Reason for Exclusion |
|---|---|
| **Single-File SHA Review Caching** | Unmodified file `A` becomes buggy when file `B` changes a callee contract, middleware, or shared type; file-hash caching introduces silent cross-file false negatives while `git patch-id` already handles rebase verdict continuity. |
| **Massive Markdown Skill Sprawl (50–100+ Prompts)** | Duplicating static/lint logic in Markdown skills violates the Poteto Pyramid; rules belong in Go code and linters, keeping at most 5 compact additive `RiskLens` checklists for semantic LLM review. |
| **Per-Repo Suppression of Critical/Security Gates (`.relman.yaml` `neverEmit`)** | Allowing author-editable repo config to silence `critical`, `high`, `MUST_KILL`, or static security findings violates Segregation of Duties and Gate Integrity (`AGENTS.md` Rule 8). Pre-existing brownfield debt is instead isolated via explicit, auditable `.relman.allow` ratchets (`allowlist.go`) that only freeze enumerated legacy findings, support monotonic subset shrinking on tangles/cycles, and fail immediately on any new regression. |
| **Offensive Exploitation Payloads / Auto-Exploit Modules** | `ReleaseManager` is a defensive review and release qualification system; Layer 8 remains bounded to authorized health, RBAC 401/403, header, Oobee accessibility, benchmark, and visual parity probes. |

---

## 7. Version Roadmap (`v0.1` to `v2.1`)

Following the principle of hardening the inner loop before scaling autonomy, `ReleaseManager` evolves across six verifiable releases:

| Version | Release Goal | Core Capabilities & Deliverables | Acceptance Milestone ("Prove It Works") |
|---|---|---|---|
| **`v0.1`** | **Deterministic Kernel, Dual Forge & Host Embedding Foundation** | - Static Go binary (`cmd/relman`), pure-Go SQLite + append-only `decisions.tsv`, global **Andon** cord, and automated English-only CI gate (`AGENT.md` compliance)<br>- Forge-neutral `ChangeRequest` model + `forge/github` (`github.ibm.com` GHES) + `forge/gitlab` (SHIP-HATS GitLab) with shared Conformance Suite<br>- Tier-major blocker policy engine (Conflicts -> Threads -> CI -> Gate -> Ready) + `git patch-id` cache<br>- MCP Server + native **Antigravity** and **Claude Code** plugins (`relman install`)<br>- `//go:embed` Web Dashboard v1 (CR queue, blocker view, TSV audit viewer, Trust Dial, Andon trigger) | Live status, blocker classification, MCP tool execution, Web Dashboard SSE updates, and Andon halt verified against a real `github.ibm.com` repo and Mock SHIP-HATS GitLab |
| **`v0.2`** | **7-Layer Source Code Review Engine** | - Role-isolated review orchestrator: `deslop`, `Comment Sicko` (`/no-comments`), proof-only multi-model `/interrogate` (drops unproven claims), 5-step `/blast-radius`, principle + orthogonal Standards-vs-Spec review, skeptical bot-thread triage (`fix`/`dismiss`/`ask`), and cross-model `decisions.tsv` `Attention` audit<br>- Web Dashboard **Multi-Layer Review Matrix** (unblended layer verdicts + reproducible commands) | Automated 7-layer review run on sample PRs/MRs surfaces reproducible bugs, tracks dropped unverified findings, and enforces security/auth escalation |
| **`v0.3`** | **Cloud Web App Multi-Way Validation Engine** | - Pure-Go CDP browser driver (`Launch`/`Doctor`/`Drive`/`Evidence`/`Cleanup`) + optional Playwright adapter<br>- Behavior Feature Map runner (`features/*.md` + `multi-surface-journeys.md`) + `/maintain-verification-skill` drift auditor<br>- Twice-reproduced baseline vs. patched verification (`benny` protocol)<br>- Pure-Go pixel-exact visual parity (`visual-parity`)<br>- Cloud API RBAC/security-header probes, **Oobee** WCAG accessibility gate, and 7-question `/benchmark-checklist`<br>- Web Dashboard **Proof Gallery** (before/after media, pixel diffs, network/console errors) | End-to-end validation against a deployed staging web app drives user journeys, verifies Oobee & API gates, detects visual regressions, and renders proofs in the Dashboard |
| **`v1.0`** | **End-to-End Release Qualification & SGTS Production Hardening** | - Contiguous verified stack shipping (bottom-up single-CR merge + forge readback + `git patch-id` validation), smart trunk-drift checks, anti-gate-loosening countersign, and side-effect liveness watchdog<br>- **Release-Cut-to-Prod Gate:** SHIP-HATS `CF_LEVEL 1-4` enforcement (SAST/SCA/DAST/SBOM/SLSA), `cstack-manifests` + ArgoCD GitOps sync check, `/ketchup` visuals-first release briefing, CAB sign-off, and **StackOps** post-deploy Golden Signals smoke check<br>- Hardened SGTS delivery: FIPS-140-3 build profile, custom CA bundle support, zero-network offline mode, `ubi9-micro` container image, CycloneDX SBOM, and SHA-256 audit bundle export | Full dry-run from `github.ibm.com` PR review/validation through SHIP-HATS `CF_LEVEL 4` qualification, CStack/ArgoCD promotion gate, and StackOps smoke check |
| **`v2.0`** | **Formal Verification, Forensics & Structural Self-Evolution** | - TLA+/TLC + Mermaid `/statechart` verification of release, approval, retry, and GitOps state machines with live code counterexample replay<br>- SQLite Trace & Heap forensics subagent analyzer<br>- Automated `/correct` mistake-class miner (extracts recurring revert/review patterns from GHES & GitLab into lints/checks) + blinded `/eval` harness for agent regression testing | Statechart verifier catches an injected concurrency/approval bug and replays it; `/correct` generates a new failing-on-past-mistake lint check |
| **`v2.1`** | **Cohesive 4-Stage Code Review, Ousterhout Arch-Slop & Formal Review MCP** | - Shared `ChangeContextPack` built once in Stage 1 + context-driven Stage 2 (`BaseSemanticRubric` + additive `RiskLens`, `requested->served` model tracking) + Stage 3 3-tier evidence gate (`PROVEN` / `CORROBORATED` / `DROPPED`, allowlisted `SafeCommandExecutor`)<br>- Managed Tier-1 SHA-256 toolchain (`internal/toolchain`: `golangci-lint`, `ruff`, `tla2tools`, optional `deslop-please`) + `relman doctor` / `tools`<br>- Native zero-CGO Go AST Ousterhout architectural slop detector (`tangle`, `field-leak`, `shallow-module`, `wide-directory`, `long-file`), multi-language `time-in-test`, 80-column ASCII diagnostic pictures (`picture.go`), and monotonic `.relman.allow` ratchet (`--allow` / `--update-allow`)<br>- Axiomatic FR-DP architecture governance (`testagent.arch.toml`: 8 layers, 7 decoupled `FR1..FR7` domains, `max_cycles = 0`, `max_module_loc = 600`, `entropy_budget_delta = 0`), text-protocol formal-review MCP tools (`relman_formal_run_start`, `relman_formal_status`, `relman_formal_decide`), 27-case deterministic `review_bench`, `check-doc-sync`, Fail-Closed `ExportAuditBundle`, and `relman install` SHA-256 manifest + `uninstall` | `go test -count=1 ./...` passes; `TestReviewBenchmarkDeterministicPrecisionRecall` holds `Precision=1.0000` (`FP=0`) and `Recall=1.0000` (`FN=0`) across all 27 deterministic fixtures; `TestSelfDogfoodReviewEngineProductionFiles` passes on all review production files; `testagent_verify_refactor` holds `entropy_delta <= 0` and `fr_matrix_status = "decoupled"`; `check-doc-sync` and `check-english` pass |

See [docs/development-plan-v2.1.md](docs/development-plan-v2.1.md) for the phased `v2.1` implementation schedule, package boundaries, schema invariants, and work-package acceptance criteria.

---

## 8. Multi-Subagent Build Team Plan (`v0.1` Execution Blueprint)

Building `ReleaseManager` applies the same isolated, contract-first, non-author-verified multi-agent pattern defined in Section 2:

```mermaid
flowchart LR
    W0["Wave 0: Foundation (1 Agent)\nGo module, internal/domain contracts,\nSQLite/TSV store, check-english lint & CI"]
    subgraph W1["Wave 1: Parallel Core Modules (4 Isolated Share Worktrees)"]
        A1["Agent 1: Forge GHES\ninternal/forge/github"]
        A2["Agent 2: Forge GitLab\ninternal/forge/gitlab"]
        A3["Agent 3: Policy & Engine\ninternal/policy + internal/store"]
        A4["Agent 4: MCP & Host Plugins\ninternal/mcp + plugins/agy & claude"]
    end
    subgraph W2["Wave 2: UI, CLI & E2E (2 Parallel Share Worktrees)"]
        A5["Agent 5: Web Dashboard & CLI\ninternal/web + cmd/relman"]
        A6["Agent 6: Dual-Forge E2E Harness\ntests/e2e (Fake GHES + Fake GitLab)"]
    end
    subgraph W3["Wave 3: Independent Verification Gate (2 Fresh Non-Author Agents)"]
        V1["Independent Live Verifier\nBuilds relman.exe, runs MCP + Web UI,\nverifies against github.ibm.com & mocks"]
        V2["Cross-Model Adversary\n/interrogate + Comment Sicko +\ncheck-english + decisions.tsv Audit"]
    end
    W0 --> W1 --> W2 --> W3
```

### 8.1 Package Ownership and Collision Prevention (`Separate Before Serializing Shared State`)

Every subagent operates in an isolated `share` workspace and owns strictly disjoint directories after **Wave 0** freezes `internal/domain`:

| Wave | Subagent Role | Owned Paths (Exclusive Write Scope) | Primary Verification Gate |
|---|---|---|---|
| **Wave 0** | `foundation-architect` | `go.mod`, `internal/domain/`, `scripts/check-english/`, `.github/`, `Makefile` | `go test ./internal/domain/...` + `check-english` zero-CJK pass |
| **Wave 1** | `forge-github-builder` | `internal/forge/github/` | Shared Forge Conformance Suite + live read-only test on `github.ibm.com` |
| **Wave 1** | `forge-gitlab-builder` | `internal/forge/gitlab/` | Shared Forge Conformance Suite against mock SHIP-HATS GitLab server |
| **Wave 1** | `policy-store-builder` | `internal/policy/`, `internal/store/` | Deterministic unit tests (tier precedence, `patch-id`, Gov Policy Lock, Andon, TSV/SQLite) |
| **Wave 1** | `mcp-plugins-builder` | `internal/mcp/`, `plugins/antigravity/`, `plugins/claude-code/` | MCP stdio/HTTP protocol tests + plugin manifest validation |
| **Wave 2** | `ui-cli-builder` | `internal/web/`, `cmd/relman/` | Embedded SPA HTTP/SSE tests + CLI binary smoke suite |
| **Wave 2** | `e2e-harness-builder` | `tests/e2e/` | Full multi-CR stack & dual-forge E2E scenarios |
| **Wave 3** | `independent-verifier` | Read-only + scratch artifacts (never edits `internal/` or `cmd/`) | Executes compiled `relman.exe`, drives Web UI in browser with screenshots, tests MCP tools live |
| **Wave 3** | `cross-model-adversary` | Read-only + audit findings report | Runs `/interrogate` repro scripts, Comment Sicko audit, `check-english`, and `decisions.tsv` transcript audit |

### 8.2 Dogfooding Rules During Build

1. **Automated English-Only Gate:** Wave 0 ships a Go test/tool enforcing [AGENT.md](AGENT.md) so any non-ASCII Chinese/CJK character in tracked source, comments, or docs fails CI immediately.
2. **Append-Only Decision Trail:** The coordinator logs every wave kickoff, interface freeze, merge decision, and revert to `decisions.tsv` per `/show-me-your-work`.
3. **Zero Author Self-Certification:** No implementation subagent marks its own wave production-ready; every merge to `main` and push to `https://github.ibm.com/ling-li2/QA.git` passes Wave 3 independent live verification first.
4. **Registry & Architecture Governance Gates (`scripts/check-doc-sync`, `testagent.arch.toml`, `TestSelfDogfoodReviewEngineProductionFiles`):** CI extracts authoritative MCP tool names (`19`), CLI subcommands, 7/8 layer enums, and `plugins/` manifest file references directly from Go source; `internal/review` production modules self-dogfood Layer 1 `deslop` and Layer 2 `comment-sicko` (max nesting depth `<= 4`, zero ignored errors); and `testagent.arch.toml` enforces 8 acyclic layers, 7 lower-triangular Axiomatic `FR1..FR7` domains, `max_module_loc = 600`, and `entropy_budget_delta = 0`.

## 9. Formal Code Review: Source-to-Lean Translation with Human Checkpoints

Status: **Core workflow, ranking, differential fidelity runner, and text-protocol MCP tools implemented (`v2.1`); automated agent translation remains proposed.** See `internal/formalreview/` (`rank.go`, `model.go`, `store.go`, `packet.go`, `decide.go`, `trail.go`), `internal/formal/fidelity/` (`fidelity.go`, `relman_policy.go`), `internal/mcp/formal_tools.go`, and `skills/relman-formal-review/SKILL.md`.

### 9.1 Goal

Use Lean 4 to find logic errors in a target repository's decision code during code review. An agent translates selected source functions into a Lean model. Lean then checks properties of that model. A property violation is only reported as a finding after it is reproduced on the real source. Humans choose what is translated, approve the translation and the properties, and sign off on every verdict.

### 9.2 Principles

1. **Layered trust.** Trust in the translator is established once, in the relman repository, by its own tests. Trust in any translation of a target repository is established again for that target. A translator passing relman's tests does not prove fidelity on new code.
2. **A proof failure is a hypothesis, not a finding.** A failed property means either the model is wrong or the source violates the property. Only a counterexample that reproduces on the source is a finding. This follows the evidence gate used by the adversarial review layer.
3. **Humans choose targets and properties.** Agents may recommend candidates and propose properties, but a human selects them. The agent that translates code must not be the one that chooses the properties to prove, otherwise it can pick properties the code already satisfies and report a clean result.
4. **Separation of roles.** The translator, the property author, and the verdict signer are three different identities, recorded per run. The verdict signer must differ from both.
5. **Proofs are checked by Lean, not by the agent.** An agent saying a proof passed is not evidence. Only the Lean kernel result and the recorded audit (no sorry, no unapproved axioms) count.

### 9.3 Pipeline

| Stage | What happens | Who acts | Output |
|---|---|---|---|
| S0 Candidate selection | relman ranks functions in the target repository by review criteria (9.4) | Agent proposes, human selects | Approved candidate list |
| S1 Translation | Agent drafts a Lean model of each selected function and a mapping table from source lines or branches to model definitions | Agent drafts, human reviews | Translation artifact with mapping and assumptions |
| S2 Fidelity check | Differential tests run identical inputs through the Go function and the Lean model; target repository tests are also run against the model where applicable | Tools run, human reviews mismatches | Fidelity result: match, or mismatch with input |
| S3 Property definition | Properties come from a specification, existing tests, or a reviewer's stated expectation | Human approves; agent may draft wording | Approved property list with source of each property |
| S4 Proof | Lean attempts each property; failed attempts return a counterexample candidate | Agent edits proofs, Lean kernel decides | Proved, or failed with counterexample |
| S5 Replay | Each counterexample is executed against the real Go function | Tool runs | Reproduced or not reproduced |
| S6 Verdict | Combines fidelity, proof, and replay results | Human signs off | Verdict (see 9.6) |

### 9.4 Candidate recommendation

relman recommends source functions to translate. Each candidate is scored on observable properties:

- **Decision shape:** the function returns allow or deny (or a state) after several branches.
- **Stakes:** it guards permissions, money, deletion, or irreversible state changes.
- **Ordering or concurrency:** its result depends on the order of inputs, shared state, or timing.
- **History:** similar code has had past defects or review findings.
- **Churn:** the function changes often.

Pure I/O, logging, rendering, and network code are excluded. The output is a ranked list with the reasons for each score. The human approves the final list, and the selection is logged in the decision trail.

### 9.5 Translation artifacts

Each translated function produces three artifacts that a reviewer must be able to read:

1. **Model:** the Lean definitions, written to be read against the source.
2. **Mapping:** a table from each source branch or line range to the Lean definition or case that represents it.
3. **Assumptions and exclusions:** inputs that were abstracted, types that were simplified, and behaviors left out (for example, map iteration order or goroutine timing). Each exclusion names what the property cannot say as a result.

### 9.6 Verdict states

| Verdict | Meaning | Blocks review? |
|---|---|---|
| PROVED | Lean proved the property, fidelity matched, and no counterexample exists in the checked model | No. Recorded as evidence only |
| PROVEN_BUG | Lean found a counterexample and it reproduces on the source | Yes, as a finding, with the replayed input attached |
| MODEL_MISMATCH | Fidelity failed or the counterexample does not reproduce on the source | No. Reported as a translation defect, and the model is sent back to S1 |
| INCONCLUSIVE | Lean could not decide within limits, or the property is outside the model | No. Reported with the reason |

Only PROVEN_BUG can produce a finding against the source code. Every other state is a message to the reviewer and does not claim anything about the source.

### 9.7 Human review points

A reviewer must act at five points. The tooling must not advance past a point without a recorded decision:

1. **Candidate approval** (S0): select which functions are worth translating.
2. **Translation approval** (S1): accept or reject the model, mapping, and assumptions.
3. **Fidelity review** (S2): inspect every mismatch and decide whether the model or the expectation is wrong.
4. **Property approval** (S3): accept or reject each property and its stated source.
5. **Verdict sign-off** (S6): accept PROVEN_BUG findings, or dismiss them with a recorded reason.

### 9.8 Required interface

The review interface, for each run, must show:

- the source function and the Lean model side by side, with mapping highlights linking matching branches;
- the assumption and exclusion list, visible without scrolling;
- the fidelity table: each input, the Go result, the Lean result, and a match mark;
- the property list with each property's source and approval state;
- for each failed property, the counterexample, the replay result on the source, and the verdict;
- the identities of the translator, the property author, and the signer.

### 9.9 Integration with the review pipeline

- The formal result is added as one optional review layer, skipped by default.
- It runs only on functions the human approved in S0.
- A PROVEN_BUG result sets that layer to FAIL and attaches the replayed input. Other states never set FAIL.
- Each decision is written to the append-only decision trail with the identities involved.

### 9.10 Implementation Status and Remaining Planned Tooling

Implemented in `v2.1`:

- **Candidate ranking (`internal/formalreview/rank.go`):** Scores AST functions using decision-branch, stakes, concurrency/order, history, and churn signals.
- **Differential fidelity runner (`internal/formal/fidelity/fidelity.go`):** Executes identical inputs through Go logic and the Lean policy model (`relman_policy.go`) and records match/mismatch verdicts.
- **Checkpoint state & packet store (`internal/formalreview/store.go`, `packet.go`, `decide.go`, `trail.go`):** Persists review runs, emits hash-sealed <=40-line ASCII step packets, enforces self-declared reviewer SoD, and appends decisions to `decisions.tsv`.
- **MCP text protocol (`internal/mcp/formal_tools.go`):** Exposes `relman_formal_run_start`, `relman_formal_status`, and `relman_formal_decide`.

Remaining planned additions:

- an automated translation generator that drafts Lean models, source mappings, and exclusion tables from arbitrary target repositories;
- a generalized counterexample replay harness executing Lean counterexamples directly against arbitrary target source functions.

### 9.11 Known limits

- **Fidelity is per target.** A translator that passed relman's tests may still mistranslate new code. Each target needs its own fidelity result.
- **Properties find only what they name.** A proof cannot report bugs that no property describes. Property discovery stays with humans.
- **Abstraction can hide defects.** Excluded behavior (concurrency, I/O, encoding) is outside what the proof covers, and the exclusion list is part of every verdict.
- **Proof cost varies.** Simple decision functions are cheap to prove. Large state machines may return INCONCLUSIVE.

### 9.12 Phasing

1. Build the review interface on a hand-written model of an existing function, so reviewers learn the screens before any agent output exists.
2. Add the fidelity runner and replay step, and test them on relman's own policy code.
3. Add agent translation and property drafting, with all human checkpoints enforced.
4. Add candidate recommendation and integration into the review pipeline.

### 9.13 Text protocol over MCP and self-declared reviewer identity

Status: **Implemented in `internal/formalreview/` and `internal/mcp/formal_tools.go`.** This subsection refines 9.7 and 9.8 for hosts that operate cleanly over chat and MCP tool packets without requiring a graphical side-by-side review screen.

#### 9.13.1 Scope of identity

The review tool does not authenticate reviewers. A reviewer identity is **self-declared**: the reviewer types a name, and the tool records it as given. This is accountability, not a security boundary. It makes each decision traceable to a named person, and it makes mistakes visible on audit. It does not prove that the named person made the decision, and it does not stop an agent from typing a name.

Every document, screen, and log entry must use the term "self-declared reviewer identity." The terms "signed," "verified," and "authenticated" must not be used for this mechanism.

Equivalent precedent already exists: the verdict tool takes the verifier name as a plain argument, and the same audit trail records it.

#### 9.13.2 Step packets

Each step of a formal review run is delivered as one text packet. A packet is the tool result the host shows to the reviewer. It has four parts:

1. a header with the run identifier, the step number out of five, and the step name;
2. the content the reviewer must judge (candidate list, translation comparison, fidelity table, property list, or counterexample with verdict);
3. the assumptions and exclusions that apply to the content, when there are any;
4. the exact next call the reviewer or agent should make, with the required fields filled in as placeholders.

Packets follow these rules:

- Plain ASCII tables. No box-drawing characters, no HTML, no images.
- At most about 40 lines per packet. Long content is split into a summary in the packet and a detail call the reviewer can request.
- Mismatches, failed properties, and unreplayed counterexamples are listed first, before passing items.
- Every packet ends with the required next call. A reviewer can answer in one chat line.

#### 9.13.3 Decision call

Each reviewer decision is a single tool call with these fields:

| Field | Required | Meaning |
|---|---|---|
| run | yes | Identifier of the review run |
| step | yes | One of: choose, model, fidelity, properties, verdict |
| decision | yes | Step-specific value, such as approve, changes, accept, dismiss |
| reviewer | yes | Self-declared name of the person making the decision |
| packet_hash | yes | The `packet_sha256` digest copied from `relman_formal_status` for the active step |
| reason | when required | Free text. Required for dismiss and for `override_mismatch` |
| selected | step choose only | Numbers of the chosen candidates |

A call with a missing required field returns an error. The tool never fills in a default reviewer or decision.

#### 9.13.4 Separation rule with self-declared names

The tool compares the reviewer name with the names already recorded for the run:

- the translator (the agent identity that drafted the model, see 9.2);
- the property author (the identity that proposed the property, see 9.2).

If the reviewer name matches either one, case-insensitively, the decision is rejected with the message that the reviewer must differ from the translator and the property author. This rule catches honest mistakes. It does not catch a reviewer who deliberately uses a different name.

#### 9.13.5 What is written to the trail

Every accepted decision is appended to the decision trail with:

- timestamp;
- run identifier and step;
- decision and reason, when present;
- the reviewer name exactly as declared;
- the calling session identifier reported by the host;
- a hash of the packet the reviewer saw, so the decision can be tied to the exact content it approved.

The trail marks each entry as self-declared. An audit view must be able to filter for entries where the calling session identifier differs from the session that produced the packet, and for entries where the reviewer name equals an agent identity.

#### 9.13.6 Agent behavior rules

These rules are part of the skill text that drives the review. They are guidance to the agent, not technical enforcement:

- The agent must not fill in the reviewer field. It must ask the person for their name and copy the packet to them.
- The agent must not make a decision call on the reviewer's behalf without the reviewer's explicit answer in chat.
- If the reviewer has not answered, the agent stops at the current step and reports that the run is waiting.

Because these rules are not technically enforced, the audit view in 9.13.5 is the control that detects violations after the fact.

#### 9.13.7 Example packet sequence

Step 1 lists candidates with scores and reasons. The reviewer answers with numbers and a name. Step 2 shows the Go and Lean lines side by side in text, with the assumptions and exclusions listed beneath them. Step 3 lists the fidelity table, with any mismatch shown first. Step 4 lists properties, each with its source, and the agent-drafted property stays pending until the reviewer approves it. Step 5 shows the counterexample as a text block, the replay result on the source, and the verdict, and asks the reviewer to accept as a finding or dismiss with a reason.

#### 9.13.8 Limits of the text protocol

- Long counterexamples are harder to read in chat. The packet shows the key inputs and the replay result, and the full trace is requested on demand.
- Line-to-line highlighting from the graphical prototype is not available. The mapping table in the packet carries the same information as text.
- Self-declared names make the trail useful for accountability, but they cannot prevent a deliberate false declaration. A deployment that needs stronger guarantees must add authentication outside this tool. That is out of scope for this design.

---

## 10. Governed Harness Evolution Kernel (`v3.0`, Loops 1-4)

ReleaseManager `v3.0` extends the verification and Poteto Pyramid foundation into a **Governed Harness Evolution Kernel** while enforcing an immutable boundary between the deterministic safety kernel (`internal/domain/**`, `internal/policy/**`, `internal/formal/**`, `internal/ship/**`, `internal/review/evidence_gate.go`, `internal/review/allowlist.go`, `testagent.arch.toml`) and evolvable outer harness surfaces (`skill`, `lens`, `prose`, `hook`, `policy`).

1. **Loop 1 — Runtime Completion Interlock (`cmd/relman/hook_interlock.go`):** Extends host lifecycle hooks (`SessionStart`, `PreToolUse`, `PostToolUse`, `Stop`) with optional Turn-0 contracts (`.relman/turn_contract.json`), `<128KB` red-line scanning on edited files, and verification-cleared `dirtyFiles` state in `<dataDir>/interlock_state.json`. Supports both `soft` default (max 2 blocks with anti-deadlock cap in `.relman.yaml`-managed repos) and `strict` mode (hard block until contract deliverables and checks exit `0`, with `RELMAN_INTERLOCK_BYPASS=1`).
2. **Loop 2 — Causal SIM & RejectionLedger (`internal/store/sim_store.go`, `sim_jsonl.go`, `internal/evolve/sim.go`):** Preserves the 6-column IM8 `decisions.tsv` format unchanged while storing problem clusters, cross-model drift flags (`DetectCrossModelDrift`), predicted-vs-observed outcomes, and SHA-256 `RejectionLedger` entries in both SQLite (`relman.db`) and secret-redacted Git JSONL mirrors (`.relman/sim/`).
3. **Loop 3 — Paired Regret, Soft-HURT & RRSI Gate (`internal/review/lenses_ext.go`, `internal/evolve/regret_gate.go`, `harness_cycle.go`):** Splits `review_bench` into `evolve` and `held_out` OOD partitions, supports `[iff]`-scoped external lenses (`.relman/lenses.yaml`), enforces Kernel Guard, Leakage Critic, Paired Regret pinning, `NEEDS_IFF_NARROWING`, Soft-HURT non-regression, and RRSI L2 always-on byte ceilings before emitting `/ketchup` promotion sign-off cards.
4. **Loop 4 — Dream-RSI Offline Replay (`internal/review/trace_capture.go`, `internal/evolve/dream_replay.go`):** Captures source-free, secret-free sanitized review traces (`ReplayTrace`) and evaluates candidate review scheduler policies off-policy over chronological train/val world splits using 2D Pareto hypervolume minus FP and sequentiality penalties (`relman_dream_replay`, `relman evolve dream`).
