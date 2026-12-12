# ReleaseManager v2.1 Development Plan

This development plan translates [design.md](../design.md) (`v2.1` architecture integrated into Sections [2](../design.md#closed-loop-structural-evolution-poteto-pyramid-pipeline), [3](../design.md#3-multi-way-source-code-review-7-layer-review-system), [4](../design.md#validating-agent-and-reviewer-changes-eval-and-dual-review_bench), [6](../design.md#6-target-architecture-for-releasemanager-singapore-govtech-sgts--enterprise-cloud), and [9](../design.md#9-formal-code-review-source-to-lean-translation-with-human-checkpoints)) into implemented work packages (`Phases 0–4`), file ownership boundaries, schema invariants, tests, and exit gates.

---

## 1. Execution Phases and Work-Package Dependency Graph

```mermaid
flowchart LR
    P0["Phase 0: Baseline Commit\nCommit verified lexical/docstring fix (6 .go files)"]

    subgraph P1["Phase 1: Foundation & Quality Ruler"]
        WP1["WP-1: Dual Benchmark Corpus\nreview_bench (fp_traps + real_bugs) & Precision/Recall"]
        WP2["WP-2: ChangeContextPack & Caller/Test Extractor\ncontext_pack.go + AST/non-Go callers"]
    end

    subgraph P2["Phase 2: Semantic Review & 3-Tier Evidence Gate"]
        WP3["WP-3: Additive Risk Lenses & Prompt Renderer\nlenses.go + 32 KiB RenderPromptContext"]
        WP4["WP-4: SafeCommandExecutor\nsandbox_exec.go (Non-Shell Allowlist Sandbox)"]
        WP5["WP-5: 3-Tier Evidence Gate & Orchestrator Wiring\nevidence_gate.go + PROVEN/CORROBORATED/DROPPED"]
    end

    subgraph P3["Phase 3: Evolution Loop & Governance Hardening"]
        WP6["WP-6: Poteto Pyramid Evolution Bridge\nevolve/correct.go -> review_bench + RiskLens"]
        WP7["WP-7: Offline Semantic Eval Command\nrelman eval --bench (evolve/eval.go)"]
        WP8["WP-8: Doc-Sync Registry & Scope Docs\nscripts/check-doc-sync + README Scope"]
        WP9["WP-9: Fail-Closed Bundle Secret Scan\nsgts/bundle.go ErrBundleSecretLeak"]
        WP10["WP-10: Install Manifest & Uninstall\ncmd/relman/hook.go .relman-manifest.json"]
    end

    subgraph P4["Phase 4: Toolchain, Debt Ratchet, Arch-Slop & Formal Review"]
        WP11["WP-11: Managed Tier-1 Toolchain\ninternal/toolchain + doctor / tools"]
        WP12["WP-12: Monotonic Debt Ratchet\nallowlist.go (.relman.allow)"]
        WP13["WP-13: Go AST Arch-Slop & time-in-test\narch_*.go + clock_audit.go + deslop-please"]
        WP14["WP-14: ASCII Diagnostic Pictures & Skills\npicture.go + SKILL.md / AGENTS.md"]
        WP15["WP-15: FR-DP Governance & Formal MCP\ntestagent.arch.toml + formalreview + formal_tools"]
    end

    P0 --> WP1
    P0 --> WP2
    WP2 --> WP3
    WP1 --> WP5
    WP3 --> WP5
    WP4 --> WP5
    WP5 --> WP6
    WP5 --> WP7
    P0 --> WP8
    P0 --> WP9
    P0 --> WP10
    WP5 --> WP12
    WP5 --> WP13
    WP8 --> WP11
    WP13 --> WP14
    WP11 --> WP13
    P3 --> WP15
```

### Parallelism Strategy

- After **Phase 0**, **WP-1** and **WP-2** run independently, while **WP-8**, **WP-9**, and **WP-10** have disjoint packages (`scripts/check-doc-sync`, `internal/sgts`, `cmd/relman/hook.go`) and can be built in parallel.
- Within **Phase 2**, **WP-3** and **WP-4** have zero mutual dependency until **WP-5** integrates them inside `interrogate.go` and `orchestrator.go`.
- Every `.go` production file under `internal/review/` must pass `TestSelfDogfoodReviewEngineProductionFiles` (nesting depth `<= 4`, zero CJK runes, zero unnecessary inline comments, zero discarded errors `_ = fn()`), and every production module across the repository must preserve `testagent.arch.toml` (`max_cycles = 0`, `max_module_loc = 600` for new/refactored review splits, `entropy_budget_delta = 0`, and lower-triangular `FR1..FR7`).

---

## 2. Phase 0 — Baseline Commit

- **Goal:** Lock the already-verified lexical/docstring indentation fix onto `main` before introducing `v2.1` packages.
- **Included Files:**
  - `internal/review/lang.go`
  - `internal/review/deslop.go`
  - `internal/review/comment_sicko.go`
  - `internal/review/structured_review.go`
  - `internal/review/orchestrator.go`
  - `internal/review/lang_test.go`
- **Verification Gate:** Working tree clean (`git status --short` empty); `CGO_ENABLED=0 go test -count=1 ./...` green on baseline commit.

---

## 3. Phase 1 — Foundation and Quality Ruler

### WP-1: Dual Benchmark Corpus (`review_bench`) and Precision/Recall Gate

- **Goal:** Establish a permanent, dual-sided regression suite measuring both false-positive resistance (`fp_traps/`) and real defect detection (`real_bugs/`).
- **Files Created (`27` deterministic cases + `2` semantic cases):**
  - `internal/review/testdata/review_bench/fp_traps/*` (`16` deterministic fixtures covering: Python triple-quoted `"""`/`'''` and prefixed `r"""`/`f"""`/`fr"""` docstrings, partial unified diff hunks starting inside existing docstrings or block comments, embedded YAML/SQL inside Go and TS backtick strings, multiline `/* ... */` JSDoc without leading `*`, causal external-API comments, package-level `regexp.MustCompile`, `//go:embed` directives, Go comments referencing JS ignores, Go `testing/synctest` & `sleep(0)`, JS/TS/Python fake timers, and Go `NewX()` `fresh` constructors + plain DTOs + read-only scalar getters).
  - `internal/review/testdata/review_bench/real_bugs/*` (`11` deterministic + `2` semantic fixtures covering: ignored errors / empty `except: pass`, hardcoded secrets, TS `as any` escapes, deep control-flow nesting, `MUST_KILL` comment suppressions, broken signature changes with broken call sites, missing auth middleware checks, race-prone shared state, `time-in-test` real `time.Sleep`, `field-leak` slice getter bypass, and wrapper-padded `shallow-module`).
  - `internal/review/bench_test.go`
- **Core Schema (`manifest.json` per fixture directory):**
  ```json
  {
    "id": "fp-py-partial-docstring-hunk",
    "kind": "fp_trap",
    "mode": "deterministic",
    "language": "python",
    "targetFile": "app/parser.py",
    "inputType": "diff",
    "expectedLayers": ["deslop", "comment-sicko"],
    "mustNotFlag": ["deep nesting", "untyped escape"],
    "mustFlag": []
  }
  ```
- **Test Assertions (`TestReviewBenchmarkDeterministicPrecisionRecall`):**
  - Iterates every `manifest.json` where `mode == "deterministic"` under `fp_traps/` and `real_bugs/`.
  - Fails immediately if any `fp_trap` produces a finding matching `mustNotFlag` (or non-zero findings when `expectedFindings == 0`).
  - Fails immediately if any `real_bug` fails to produce its `mustFlag` pattern in `expectedLayers`.
  - Logs aggregate `TP`, `FP`, `FN`, `Precision`, and `Recall` via `t.Logf`.
- **Done Criteria:** Deterministic `Precision == 1.00` (`FP == 0`) and `Recall == 1.00` (`FN == 0`) inside `go test ./internal/review/...`.

### WP-2: Unified `ChangeContextPack` and Multi-Language Caller/Test Extractor

- **Goal:** Eliminate repeated file scanning across layers and feed downstream semantic review structured symbol definitions, 1-hop callers, related test files, and risk-surface tags.
- **Files to Create / Modify:**
  - Create `internal/review/context_pack.go`
  - Create `internal/review/context_pack_test.go`
  - Refactor shared snapshot helpers from `internal/review/blast_radius.go` where beneficial without breaking existing exported signatures.
- **Concrete Types and Functions (`context_pack.go`):**
  - Types defined in `design.md` Section 3.1: `RiskSurface`, `CallerRef`, `SymbolContext`, `ChangeContextPack`.
  - `BuildChangeContextPack(ctx context.Context, cfg ContextPackConfig) (ChangeContextPack, error)`:
    1. Hydrates disk `RawContent` via `hydrateDiffRawContents` and records `FileLineBounds[path]` from hydrated line count (or max hunk line number when offline).
    2. Extracts touched Go symbols (`go/ast`) plus Python/TS function and class signatures (`startLine..endLine` body slices from hydrated files).
    3. Finds up to `5` 1-hop callers per modified exported/public symbol across repository files matching `walkFilter` and `IsSourceCodePath`.
    4. Locates sibling unit test files (`*_test.go`, `test_*.py`, `*_test.py`, `*.test.{ts,tsx,js,jsx}`, `*.spec.{ts,tsx,js,jsx}`) up to bounded snippet limits.
    5. Classifies additive `RiskSurfaces` (`auth`, `persistence`, `concurrency`, `api-contract`, `iac-security`) from paths, imports, changed identifiers, and `SymbolContext.BreakingDelta`.
- **Unit Tests (`context_pack_test.go`):**
  - Enclosing Go/Python/TS function body extraction from partial diff hunk lines.
  - 1-hop caller extraction respecting `.relmanignore` / `excludeDirs` (never picks up callers in `.venv` / `node_modules`).
  - Related test file discovery and `FileLineBounds` accuracy with and without `RepoRoot`.
  - Deterministic `RiskSurface` tagging across auth handlers, SQL queries, goroutines/locks, breaking signatures, and K8s/Terraform manifests.
- **Done Criteria:** `ChangeContextPack` builds cleanly for both disk-backed repos and diff-only inputs with `TestSelfDogfoodReviewEngineProductionFiles` passing.

---

## 4. Phase 2 — Context-Driven Semantic Review and 3-Tier Evidence Gate

### WP-3: Additive Risk Lenses and Budgeted Context Prompt Builder

- **Goal:** Upgrade semantic interrogation input from raw truncated diffs to context-rich, token-bounded prompts augmented by compact additive checklists.
- **Files to Create:**
  - `internal/review/lenses.go`
  - `internal/review/lenses_test.go`
- **Concrete Types and Functions:**
  - `type RiskLens struct` and `BuiltInRiskLenses() map[RiskSurface]RiskLens` (`auth`, `persistence`, `concurrency`, `api-contract`, `iac-security`; max 6 checklist items per lens).
  - `MatchRiskLenses(surfaces []RiskSurface) []RiskLens`: returns ordered lenses to append **after** `BaseSemanticRubric` (additive-only).
  - `RenderPromptContext(pack ChangeContextPack, maxBytes int) RenderedPrompt`: enforces `maxBytes` (default `32768`) in strict priority order:
    1. Unified diff hunks + `FileLineBounds` header
    2. Modified `SymbolContext.Definition` bodies
    3. `CallerRef` slices & `BreakingDelta` notes
    4. `RelatedTests` slices
    5. `DeterministicFindings` digest (`file:line summary` only so the LLM avoids duplicate work)
- **Unit Tests (`lenses_test.go`):**
  - Additive property: `BaseSemanticRubric` always appears even when multiple or zero `RiskSurface` tags fire.
  - Hard byte budget: `RenderPromptContext` never exceeds `maxBytes` when fed a 200 KiB synthetic multi-file diff, while preserving high-priority diff hunks and symbol definitions before dropping test excerpts.
- **Done Criteria:** Deterministic prompt rendering stays strictly `<= maxBytes` with zero dropped hunks on normal changes and 100% test coverage of all 5 lenses.

### WP-4: Safe Non-Shell Command Executor

- **Goal:** Replace raw shell execution (`cmd /C` / `sh -c`) for LLM-generated candidate `ReproCommand` values with a non-shell allowlisted runner compliant with IM8 hygiene rules.
- **Files to Create:**
  - `internal/review/sandbox_exec.go`
  - `internal/review/sandbox_exec_test.go`
- **Concrete Types and Functions:**
  - `type SafeCommandExecutor struct { Timeout time.Duration; AllowedPrefixes [][]string }`
  - `ParseSafeArgv(command string) ([]string, error)`: tokenizes quoted arguments directly without invoking a shell; fails immediately on `|`, `;`, `&&`, `||`, `>`, `<`, `` ` ``, `$(`, `&`, `\n`, or arguments containing `..` path traversal outside `WorkDir`.
  - `ValidateAllowedArgv(argv []string, allowlist [][]string) error`: validates normalized executable + leading subcommand/module flags against the explicit read/test allowlist (`go test`, `go vet`, `go build`, `pytest`, `python -m pytest`, `python -m unittest`, `python -m py_compile`, `npm test`, `npx tsc --noEmit`, `node --test`, `cargo test`, `cargo check`).
  - `scrubSecretEnv(env []string) []string`: strips `GITHUB_TOKEN`, `RELMAN_GITHUB_TOKEN`, `GH_ENTERPRISE_TOKEN`, `GITLAB_TOKEN`, `RELMAN_GITLAB_TOKEN`, `RELMAN_INTERROGATE_API_KEY`, `OPENAI_API_KEY`, `AWS_SECRET_ACCESS_KEY`, and similar token env vars before execution.
- **Unit Tests (`sandbox_exec_test.go`):**
  - Rejects shell chaining (`go test ./... && rm -rf /`), subshells (`$(cat /etc/passwd)`), redirects (`> out`), arbitrary binaries (`curl`, `powershell`, `bash`), and `../` traversal.
  - Accepts valid test commands (`go test -run TestAuth ./internal/...`, `pytest tests/test_auth.py -k foo`).
  - Verifies credential env vars are stripped from child processes.
- **Done Criteria:** Zero LLM-originated strings reach `cmd /C` or `sh -c`; rejected commands return structured reason without `Proven: true`.

### WP-5: 3-Tier Evidence Gate, Grounding Verification, Served-Model Capture, and Orchestrator Wiring

- **Goal:** Connect Stage 1 (`ChangeContextPack`) into Stage 2 (`Interrogate` + `OpenAICompatRunner`) and Stage 3 (`EvaluateCandidateTier`), exposing `PROVEN` / `CORROBORATED` / `DROPPED` findings while honoring Proof-Only blocking guarantees.
- **Files to Create / Modify:**
  - Modify `internal/domain/v2.go`: add optional `EvidenceTier string \`json:"evidenceTier,omitempty"\``, `FailurePath string \`json:"failurePath,omitempty"\``, `Key string \`json:"key,omitempty"\``, and `Picture string \`json:"picture,omitempty"\`` to `ReviewFinding` plus tier constants (`EvidenceTierProven`, `EvidenceTierCorroborated`, `EvidenceTierDropped`).
  - Create `internal/review/evidence_gate.go`
  - Create `internal/review/evidence_gate_test.go`
  - Modify `internal/review/interrogate.go`:
    - Add `ContextPack *ChangeContextPack` and `StrictCorroborated bool` / `AllowCorroborated bool` handling on `InterrogateRequest` / `InterrogateConfig` (note: default `OSCommandExecutor` remains used for trusted explicit deterministic checks/tests; LLM-sourced candidate `ReproCommand` uses `SafeCommandExecutor` when `cfg.Executor == nil`).
    - Decode `Model string \`json:"model"\`` in `chatCompletionResp` and record `requested->served` when served differs from configured `r.cfg.Model`.
    - Ask model responses to optionally populate `failurePath` and `citedSymbols`.
    - Route candidates through `EvaluateCandidates(ctx, pack, runners, candidates, executor)`:
      - `PROVEN`: `Proven: true`, `Confidence: 4–5`, `EvidenceTier: "proven"` (counts toward `LayerFail`).
      - `CORROBORATED`: passes `VerifyGrounding` + non-empty `FailurePath` + (`>= 2` runner agreement on `RootCauseKey` OR dedicated skeptical confirmation pass); emits `Proven: false`, `Confidence: 3`, `EvidenceTier: "corroborated"` (surfaces as `LayerPassNotes` unless strict-corroborated fails; never silently escalates to `FAIL`).
      - `DROPPED`: rejected by grounding, rejected by `SafeCommandExecutor` without corroboration, or failing skeptical pass; increments `DroppedCount`.
  - Modify `internal/review/orchestrator.go`:
    - Build `ChangeContextPack` once up front in `Orchestrator.Run` via `BuildChangeContextPack` and attach to shared state for Layers 1–5 (`Interrogate` consumes `ContextPack` and Stage 1 `DeterministicFindings` digest).
  - Modify `cmd/relman/dx_cmd.go`:
    - Display `[PROVEN]` vs `[CORROBORATED]` badges cleanly in `printCompactCheckSummary` and add `--strict-corroborated` flag (default `false`) to `relman check`.
- **Unit & Integration Tests (`evidence_gate_test.go`):**
  - Hallucinated file name or out-of-bounds line number -> `DROPPED` regardless of LLM severity claim.
  - Non-repro candidate with valid `File:Line`, grounded symbol, concrete `FailurePath`, and 2-model consensus (or skeptical confirmation) -> `CORROBORATED` (`Confidence: 3`, verdict `PASS+NOTES`, zero false `FAIL`).
  - Candidate with valid `SafeCommandExecutor` repro failure -> `PROVEN` (`Confidence: 4`, verdict `FAIL`).
  - Mock HTTP server returning `"model": "gpt-4o-2024-08-06"` for request `"gpt-4o"` records `"gpt-4o->gpt-4o-2024-08-06"` cleanly in `ModelsUsed`.
- **Done Criteria:** All existing `review_test.go` and `tests/e2e` suites pass unchanged alongside `evidence_gate_test.go`, `ReviewMatrix` backward compatibility preserved.

---

## 5. Phase 3 — Evolution Loop and Governance Hardening

### WP-6: Poteto Pyramid Evolution Bridge (`internal/evolve/correct.go`)

- **Goal:** Feed real false positives and escaped defects directly into `review_bench/` fixtures and Stage 2 `RiskLens` additions before promoting mature checks into deterministic Go code.
- **Files to Modify:**
  - `internal/evolve/correct.go`
  - `internal/evolve/evolve_test.go`
- **Deliverables:**
  - Extend `CorrectOutput` with optional `BenchmarkManifestJSON` and `SuggestedRiskSurface` / `ChecklistRule` so recurring mistake classes generate ready-to-commit `review_bench` skeletons (`fp_trap` or `real_bug`) alongside Poteto Pyramid promotion targets.
- **Done Criteria:** Unit tests verify `AnalyzeLessons` produces valid `review_bench` JSON fixtures for both missed-bug and false-positive lessons.

### WP-7: Offline Semantic Evaluation Harness (`relman eval --bench`)

- **Goal:** Allow engineers to test prompt changes, `RiskLens` updates, and new models against `review_bench` using the existing blinded evaluator (`internal/evolve/eval.go`).
- **Files to Modify:**
  - `internal/evolve/eval.go` (optional benchmark runner helper)
  - `cmd/relman/v2_cmd.go`, `cmd/relman/v2_test.go`
- **Deliverables:**
  - Add `--bench <dir>` and `--json` support to `relman eval` (preserving all existing `--rubric` / A/B behavior): loads `review_bench` manifests, runs `RunReview`, scores `FP`, `FN`, `Precision`, `Recall`, and `CorroboratedRate`, cleanly marking `SKIPPED` if semantic fixtures are selected without configured LLM endpoints.
- **Done Criteria:** `relman eval --bench internal/review/testdata/review_bench --json` runs deterministically offline in tests and prints exact metrics.

### WP-8: Registry-Based `scripts/check-doc-sync` and README Scope

- **Goal:** Eliminate documentation drift programmatically using symbol registries extracted from Go code instead of fragile English-sentence count regexes.
- **Files to Create / Modify:**
  - `scripts/check-doc-sync/main.go`
  - `scripts/check-doc-sync/main_test.go`
  - `README.md` (add concise `## Scope & Non-Goals` section)
  - `Makefile` (wire `go run ./scripts/check-doc-sync` next to `check-english`)
- **Deliverables:**
  - AST/token parser extracting: (1) all MCP tool names from `internal/mcp/`, (2) all top-level CLI subcommands from `cmd/relman/`, (3) all `ReviewLayer` and validation probe kinds from `internal/domain/`, and (4) file paths referenced in `plugins/` manifests.
  - Verifies every registered identifier appears in `README.md` / `design.md` and flags stale documentation references to removed commands/tools.
- **Done Criteria:** `go run ./scripts/check-doc-sync` exits `0` on current docs and fails `!= 0` on injected missing or phantom symbol names in `main_test.go`.

### WP-9: Fail-Closed Audit Bundle Secret Scan (`internal/sgts/bundle.go`)

- **Goal:** Enforce IM8 Rule 10 across CAB/IM8 audit bundle exports without ever mutating evidence digests or flagging legitimate corporate hosts.
- **Files to Modify:**
  - `internal/sgts/bundle.go`
  - `internal/sgts/sgts_test.go`
- **Deliverables:**
  - Export `ErrBundleSecretLeak = errors.New(...)` and read-only `ScanBundleArtifactsForSecrets(artifacts map[string][]byte) error` invoked inside `ExportAuditBundle` before writing `outDir` and `manifest.sha256`.
  - Scans only high-confidence secret signatures (`-----BEGIN ... PRIVATE KEY-----`, `ghp_`, `gho_`, `github_pat_`, `glpat-`, `AKIA[0-9A-Z]{16}`, `Authorization: Bearer `, `Set-Cookie:` with non-redacted token values); permits SHA-256 hex digests, `[REDACTED]` placeholders, and `RepoRef.Host` domains (`github.ibm.com`, `gitlab.sgts.gov`).
- **Done Criteria:** Exporting a bundle containing a literal `glpat-` or private key aborts cleanly with `errors.Is(err, ErrBundleSecretLeak)` leaving zero partial files in `outDir`; clean bundles with corporate hosts pass unaffected.

### WP-10: Install Manifest and Safe Uninstall (`cmd/relman/hook.go`)

- **Goal:** Give `relman install` reversible, tamper-aware plugin lifecycle management across `antigravity` and `claude-code`.
- **Files to Modify:**
  - `cmd/relman/hook.go`
  - `cmd/relman/dx_test.go`
- **Deliverables:**
  - Write `.relman-manifest.json` (`version`, `host`, `installedAt`, map of relative paths -> SHA-256 hex digest) into each installed plugin directory during `relman install`.
  - Add `relman uninstall` subcommand (`--host antigravity|claude-code|all`, `--target`, `--force`, `--dry-run`): deletes files whose current SHA-256 matches the manifest digest and aborts with a clear conflict message if a file was edited locally unless `--force` is passed.
- **Done Criteria:** Install -> clean uninstall leaves target free of relman-managed files; local edits are preserved unless `--force` is set.

---

## 6. Phase 4 — Managed Toolchain, Monotonic Debt Ratchet, Arch-Slop & Formal Review

### WP-11: Managed Tier-1 SHA-256 Toolchain & Rust Stack Detection

- **Files:** `internal/toolchain/{registry,manager,doctor}.go`, `cmd/relman/tools_cmd.go`
- **Deliverables:**
  - Pin verified SHA-256 artifacts in `BuiltInSpecs()` for `golangci-lint`, `ruff`, `tla2tools`, and `deslop-please` (`v0.2.0` prebuilt Linux `amd64`/`arm64` and macOS `arm64`, with `Installable: false` and `cargo install deslop-please` hint on unsupported targets such as Windows).
  - Detect Rust repositories (`Cargo.toml` / `.rs`) alongside Go, Python, JS/TS, TLA+, and Lean 4 in `InspectRepo` and `relman doctor` / `relman tools` with offline and mirror support.

### WP-12: Monotonic `.relman.allow` Debt Ratchet

- **Files:** `internal/review/allowlist.go`, `internal/gitctx/config.go`, `internal/review/orchestrator.go`, `internal/domain/v2.go`, `cmd/relman/dx_cmd.go`
- **Deliverables:**
  - Parse and write sorted plain-text `<layer> <key>` records (`ReadAllowList`, `WriteFile`), supporting `.relman.allow`, `.relman.yaml` `allowFile`, `--allow`, and `--update-allow`.
  - Compute line-drift-resilient fallback hash keys and explicit keys (`cycle:`, `tangle:`, `field-leak:`, `shallow-module:`, `time-in-test:`, `wide-directory:`, `long-file:`) with bracket-aware subset shrinking on `cycle:` and `tangle:`.
  - Apply post-layer filtering in `RunReview` and report `AllowedCount`, `AllowedTotal`, and `FixedAllowedTotal` so brownfield repos never block on frozen legacy debt while regressions fail immediately.

### WP-13: Multi-Language `time-in-test`, Native Go AST Arch-Slop & `deslop-please`

- **Files:** `internal/review/{clock_audit,arch_graph,arch_graph_ast,arch_bodies,arch_slop,structured_spec,lint_parse}.go`
- **Deliverables:**
  - Multi-language `time-in-test` detector across Go, Python, JS/TS, and Rust with `testing/synctest`, fake-clock, `sleep(0)`, and `Benchmark*` / `#[bench]` exemptions.
  - Native zero-CGO Go AST Ousterhout architectural slop engine built on a `Thing` graph + iterative Tarjan SCC (`< 550` LOC per file, nesting `<= 4`): catches cross-module/oversized `tangle` cycles, getter/setter-penetrating `field-leak` (exempting Go `NewX()` `fresh` constructors and plain DTOs), wrapper-padding-immune `shallow-module` (`hidden <= shown`, ignoring `wrapperNoop` / `wrapperForwarder`), `wide-directory` (>15 members), and `long-file` (>2,000 lines).
  - Split `structured_spec.go` and `lint_parse.go` so `structured_review.go` and `lint.go` remain under 600 LOC, and decode `deslop-please --format json` findings into `PROVEN` outputs.

### WP-14: 80-Column ASCII Diagnostic Pictures & Anti-Gaming Skills

- **Files:** `internal/review/picture.go`, `picture_test.go`, `orchestrator.go`, `cmd/relman/dx_cmd.go`, `plugins/{antigravity,claude-code}/skills/relman-review/SKILL.md`, `plugins/antigravity/rules/AGENTS.md`
- **Deliverables:**
  - Render 80-column box-drawing diagrams (`RenderCirclePicture` highlighting the cheapest cut `┃`, `RenderSpreadPicture`, `RenderBarPicture` with threshold `│` and overflow `⋯`, and `RenderClockCallsPicture`) embedded in `ReviewFinding.Picture`, Markdown `text` code blocks, and compact CLI output.
  - Enforce first-principles structural fixes in agent rules and skills, forbidding mechanical wrapper/getter workarounds and requiring Before/After structure diagrams.

### WP-15: Axiomatic FR-DP Governance & Formal-Review MCP Text Protocol

- **Files:** `testagent.arch.toml`, `internal/formalreview/{model,rank,packet,decide,store,trail}.go`, `internal/formal/fidelity/{fidelity,relman_policy}.go`, `internal/mcp/formal_tools.go`
- **Deliverables:**
  - Enforce 8 acyclic layers and 7 decoupled lower-triangular Axiomatic `FR1..FR7` domains (`max_cycles = 0`, `max_module_loc = 600`, `entropy_budget_delta = 0`).
  - Expose candidate ranking, Go-vs-Lean differential fidelity, SHA-256 packet hashing, and self-declared reviewer SoD via `relman_formal_run_start`, `relman_formal_status`, and `relman_formal_decide`.

---

## 7. Schema and Backward-Compatibility Matrix

| Component | Additive Change in `v2.1` | Preserved Invariant |
|---|---|---|
| `domain.ReviewFinding` | Optional `EvidenceTier`, `FailurePath`, `Key`, `Picture` (`omitempty`) | `Proven` (`bool`), `Severity`, `Confidence` (`1..5`), JSON unmarshaling of pre-`v2.1` payloads |
| `domain.ReviewMatrix` | Optional `AllowedCount` / `AllowedTotal` / `FixedAllowedTotal` | Unblended 7 layers; `LayerSkipped` stays explicit for unconfigured layers |
| `relman check` | `--strict-corroborated`, `--allow`, `--update-allow`, `[PROVEN]`/`[CORROBORATED]` tags, ASCII pictures | Default exit codes (`0` non-strict, `1` on `--strict` failure) and compact output |
| `internal/mcp` tools | Expanded to `19` registered tools (+ `relman_formal_run_start`, `relman_formal_status`, `relman_formal_decide`) | Existing tool schemas unchanged; compact outputs stay context-window safe |
| `relman install` / `uninstall` | `.relman-manifest.json` written on install; `uninstall` command | Default `--host all`, `--target`, Space-safe Windows paths, local non-OneDrive `RELMAN_DATA_DIR` |
| `internal/review/*.go` | `context_pack.go`, `lenses.go`, `sandbox_exec.go`, `evidence_gate.go`, `allowlist.go`, `clock_audit.go`, `arch_*.go`, `picture.go`, `structured_spec.go`, `lint_parse.go` | Must pass `TestSelfDogfoodReviewEngineProductionFiles` (`<=4` nesting depth, zero `_ =` ignores) & `testagent.arch.toml` (`max_module_loc = 600` on new/split files) |

---

## 8. Phase-Gate Verification Checklist

Run the full verification script after completing **every** phase (no exceptions):

```powershell
$ErrorActionPreference = 'Stop'
go run ./scripts/check-english
go run ./scripts/check-doc-sync
go vet ./...
$env:CGO_ENABLED = '0'
go test -count=1 ./internal/...
go test -count=1 ./cmd/relman/... ./tests/...
go test ./internal/review -v -run "TestReviewBenchmarkDeterministicPrecisionRecall|TestSelfDogfoodReviewEngineProductionFiles"
go build -ldflags="-X main.Version=2.1.0" -o .\bin\relman.exe ./cmd/relman
.\bin\relman.exe version
.\bin\relman.exe doctor --json
```

- Every architecture-changing commit must also pass `testagent_verify_refactor` (`entropy_delta <= 0`, `cycles_ok = true`, `layers_ok = true`, `fr_matrix_status = "decoupled"`).
