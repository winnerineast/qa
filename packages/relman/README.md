# ReleaseManager (`relman`) `v2.0`

**An evidence-gated release engineering workbench for teams using AI coding agents — uniting source review, multi-way app validation, formal statechart verification, deterministic PR/MR stack qualification, contiguous shipping, and self-evolving guardrails in one zero-CGO Go binary.**

ReleaseManager pairs an **air-gapped Web Dashboard** (`relman ui`) for human operators with a **23-tool MCP Server + `PreToolUse`/`PostToolUse`/`Stop` completion interlock hooks** (`relman mcp`, `relman hook`) for AI coding agents (`Antigravity` and `Claude Code`), across both **GitHub / GitHub Enterprise Server (GHES)** and **GitLab / SHIP-HATS**.

---

## Why ReleaseManager? (Purpose & Value)

AI coding agents accelerate implementation, yet teams still hit the same release failure modes: unverified patches stacked across PRs, author self-approvals, skipped security scans, speculative code-review noise, visual UI regressions, and pushes made during an active incident.

ReleaseManager `v2.0` eliminates those failure modes structurally:

1. **Zero speculative review noise:** Only findings backed by an executed check or concrete line evidence survive (`internal/review`), while unverified claims are dropped and tracked explicitly.
2. **Real runtime & visual proof:** Compiling is never treated as proof. Live HTTP security-header/RBAC probes, pure-Go pixel-exact PNG diffs, Oobee WCAG accessibility checks, `benny` 2x/2x bug repros, and 7-question benchmark vetting establish empirical readiness (`internal/validate`).
3. **Deterministic tier-major stack gatekeeper:** Evaluates open PRs/MRs bottom-up across **Tier 0 (`ANDON`) -> Tier 1 (conflicts) -> Tier 2 (review threads) -> Tier 3 (`CF_LEVEL` 1-4 security checks) -> Tier 4 (approvals, SoD, verifier verdicts)** without author self-certification (`internal/policy`).
4. **Formal guarantees + Production Policy Lock:** Explicit-state BFS model checking with fault-injection falsifiability (`internal/formal`) mathematically backs `ProdPolicyLock` — enforcing `supervised` confirmation on `prod` and protected branches (`main`, `master`, `prod`, `production`, `release/*`).
5. **Visual human sign-off & tamper-evident compliance:** Generates `/ketchup` sign-off briefings (`internal/ship`), validates CStack/ArgoCD GitOps promotion + StackOps Golden Signals, and seals SHA-256 CAB/IM8 audit bundles (`internal/sgts`).
6. **Compounding system quality:** Mines SQLite execution traces (`internal/forensics`) and recurring mistake classes from `decisions.tsv` (`internal/evolve`), turning repeated prose reminders into automated Go checks (`/correct`).

---

## How the Full `v2.0` Workflow Works (End-to-End)

```text
1. Local Diff & App Validation  ──▶  2. Push PR/MR Stack to Forge  ──▶  3. Blocker? Fix & Re-push
   (7-Layer Review + 8 Probes)        (Tier 0..4 Gate + Formal Check)    (git patch-id preserves valid proofs)
                                                                                 │
5. Contiguous Ship & CAB Bundle ◀──  4. /ketchup Human Sign-Off ◀─────────────────┘
   (ProdPolicyLock + SHA-256 Seal)    (READY Exit 0 + Mermaid Topology)
```

### 1. How does ReleaseManager know WHERE my code is, WHAT to review, and WHEN to start?

ReleaseManager supports **two complementary scopes** (local pre-PR code + remote PR/MR queues), both triggered **on demand** via CLI, MCP tools, or Web Dashboard buttons:

- **Local Source Review & Live App Validation (before or after pushing):**
  - Point `relman review` (or MCP `relman_run_review`, or Web UI **Run 7-Layer Review**) at a unified diff (`--diff patch.diff` / `--diff -`) or repository path (`--repo-dir .`). Directory scans automatically skip internal VCS/state directories (`.git`, `.hg`, `.svn`, `.relman`) as well as overridable virtualenvs/dependencies/build trees (`.venv*`, `*.egg-info`, `third_party`, `workspaces`, `vendor`, `node_modules`, `build`, `dist`, `target`, `__pycache__`), and evaluate ordered last-match-wins overrides (`--exclude` / Web `excludeDirs` > `.relmanignore` > `.gitignore` > overridable defaults, so `!build/` or `!workspaces/` in `.relmanignore` opts those paths back in).
  - Point `relman validate` (or MCP `relman_validate_app`) at a running local/staging `--url`, Oobee JSON report, 7-question benchmark JSON, or `--baseline` / `--candidate` PNG screenshots.
- **Remote Repository PR/MR Stack Evaluation (GHES & SHIP-HATS GitLab):**
  - Bind the remote forge coordinates (`--forge github|gitlab`, `--host <hostname>`, `--repo <namespace/name>`, with `GITHUB_TOKEN` or `GITLAB_TOKEN`).
  - **AI Agents (MCP):** pass `repo: { forge, host, namespace, name }` in any stack/CR MCP call (typically inferred from your local `git remote`).
  - **Entire open stack (default):** fetches all open PRs/MRs, chains child branches onto parent branches (`headBranch -> baseBranch`), or narrows to specific PRs via `--cr <num>` / MCP `numbers: [101, 102]`.
  - **Independent Verification (`--require-verifier`):** a separate reviewer or verifier agent (`verifier != author`) binds runtime proof (`headSha`, `patchId`, and level `live-ui-verified`, `benchmark-vetted`, `oobee-verified`, or `formal-checked`) via the GUI, CLI `relman verify record`, or MCP `relman_record_verdict`.

### 2. What does ReleaseManager actually check? (Data Flow & Functional Breakdown)

#### End-to-End `v2.0` Data Flow Diagram

```mermaid
flowchart TD
    Local["Local Diff / Repo / App URL\n(PNGs, Oobee JSON, Trace Samples)"]
    Forge["Remote Forge API\n(GHES REST+GraphQL or SHIP-HATS GitLab v4)"]
    Store["Local SQLite State (relman.db) + Audit Log (decisions.tsv)\nAndonState · TrustMode · VerificationVerdicts · Countersigns"]

    Local -->|"Unified Diff + AST + Exec Probes"| Rev["1. 7-Layer Source Review\n(internal/review)"]
    Local -->|"PNG Diff + HTTP Headers + Oobee + Bench"| Val["2. 8-Layer App Validation\n(internal/validate)"]
    Local -->|"TraceSamples"| For["6a. SQLite Trace Forensics\n(internal/forensics)"]

    Forge -->|"PR/MR Stack, HeadSHA, Mergeable,\nSecurity Scans, Reviews, Threads"| Policy["3. Tier-Major Policy Gate & Stack Order\n(internal/policy + internal/forge)"]
    Store -->|"Active Andon, Trust, Verdicts,\nPatchID Matches, Countersigns"| Policy
    Model["Statechart BFS Checker\n(internal/formal)"] -->|"Safety Invariants + Falsifiability"| Policy

    Policy -->|"Tier 0: ANDON?"| Halt["BLOCKER (Exit 8)\nHook PreToolUse Denies Push/Merge"]
    Policy -->|"Tier 1-2: Conflicts or Open Threads?"| Block1["BLOCKER (Exit 2 / Exit 3)"]
    Policy -->|"Tier 3: Missing/Failed CF_LEVEL 1-4 Scan?"| Block2["BLOCKER (Exit 4: cf_compliance_gap)"]
    Policy -->|"Tier 4: Draft, Blocked, SoD Self-Approve, Unverified?"| Block3["BLOCKER (Exit 6: merge_gate)"]
    Policy -->|"READY (Exit 0) + Contiguous Verified Run"| Ship["4. /ketchup Briefing & Contiguous Ship\n(internal/ship + ProdPolicyLock)"]

    Rev & Val & Ship & Store -->|"GitOps Gate + Golden Signals + SHA-256"| SGTS["5. SGTS Production & CAB Bundle\n(internal/sgts -> manifest.sha256)"]
    Store & Rev -->|"Recurring Mistake Clustering (/correct)"| Evolve["6b. Poteto Pyramid & Blinded /eval\n(internal/evolve -> deletable rules)"]

    Rev & Val & Model & Policy & Ship & Evolve --> Surfaces["Multi-Surface Output\nWeb GUI (4 Tabs + SSE) · 19 MCP Tools · CLI JSON/Exit Codes"]
```

#### Architecture Deep-Dive: 7-Layer Source Review & 8-Layer App Validation

The diagram below shows how the **7 Source Code Review layers** (`internal/review`) and **8 Multi-Way Application Validation layers** (`internal/validate` together with `policy`, `forensics`, `formal`, and `sgts`) run as independent, evidence-gated pipelines before feeding the deterministic Tier 0-4 release gate:

```mermaid
flowchart TD
    subgraph Review7["7-Layer Evidence-Gated Source Code Review (internal/review)"]
        direction TB
        RIn["Inputs: Git Diff / Repo Files / Bot Threads / decisions.tsv"]
        R1["L1: deslop + static linters\nAI slop + go vet / golangci-lint / ruff /\nmypy / eslint / tsc / semgrep + walkFilter"]
        R2["L2: comment-sicko\n5-item keep list + MUST_KILL\nsuppressions & workaround flags"]
        R3["L3: interrogate\nProof-only command execution\n(SKIPPED if unconfigured; unproven dropped)"]
        R4["L4: blast-radius\nGo AST caller/contract impact\n+ 5-step confidence ladder"]
        R5["L5: structured-review\nSMALL/BIG auto-scale + orthogonal\nStandards vs Spec + A/B/C options"]
        R6["L6: bot-triage\nUntrusted bot threads -> fix / dismiss /\nask (SKIPPED when 0 threads)"]
        R7["L7: audit-trail\ndecisions.tsv & verdict audit\n(SKIPPED when empty; SoD enforced)"]
        ROut["Unblended ReviewMatrix\nPer-layer PASS / PASS+NOTES / FAIL / SKIPPED\nsurvivingTotal · droppedTotal · Attention[]"]

        RIn --> R1 & R2 & R3 & R4 & R5 & R6 & R7
        R1 & R2 & R3 & R4 & R5 & R6 & R7 --> ROut
    end

    subgraph Validate8["8-Layer Multi-Way Application Validation (internal/validate + policy / forensics / formal / sgts)"]
        direction TB
        VIn["Inputs: App URL / Feature Maps / PNGs / Oobee / Bench / Traces / TLA+ / Lean 4"]
        V1["L1: HTTP Compliance Probes\nHealth, Security Headers (CSP/XFO/XCTO),\nRBAC 401/403, Secret-Leak Hygiene"]
        V2["L2: Live App Driver & Feature Map\nHTTPAppDriver or SubprocessAppDriver\nLaunch -> Doctor -> Drive -> Evidence -> Cleanup"]
        V3["L3: Anti-Rot Drift Audit\nFeature Map routes & selectors vs source\n(clean | changed | blocked)"]
        V4["L4: benny 2x/2x Bug-Fix Proof\n2/2 baseline repro + 2/2 patched pass\n(PROVEN_FIXED | NOT_FIXED | INCONCLUSIVE)"]
        V5["L5: Independent Verdicts & Oobee A11y\nZero critical/mustFix WCAG gate +\nSoD (verifier != author) + git patch-id"]
        V6["L6: Sealed-Baseline Visual Parity\nSHA-256 baseline seal + pure-Go\npixel RGBA diff (magenta overlay)"]
        V7["L7: 7-Q Benchmark & Trace Forensics\n>=5 alternating A/B runs (Q1-Q7) +\nSQLite CPU/heap/p99 forensics"]
        V8["L8: Formal (BFS/TLC/Lean 4) & SGTS\nBuilt-in BFS + external TLA+/TLC + Lean 4/Mathlib\n(0 sorry/axiom) + ArgoCD & StackOps signals"]
        VOut["ValidationReport & Signed Proof\nOverallVerdict · VerificationLevel\n(live-ui | oobee | benchmark | formal)"]

        VIn --> V1 & V2 & V3 & V4 & V5 & V6 & V7 & V8
        V1 & V2 & V3 & V4 & V5 & V6 & V7 & V8 --> VOut
    end

    Gate["Tier 0-4 Policy Gate, /ketchup Sign-Off & CAB Bundle\n(internal/policy · internal/ship · internal/sgts)"]
    ROut --> Gate
    VOut --> Gate
```

#### 7-Layer Source Code Review Expanded (`internal/review`)

Orchestrated by `review.RunReview` (`internal/review/orchestrator.go`), each layer emits an unblended `ReviewLayerResult` (`PASS`, `PASS+NOTES`, `FAIL`, or `SKIPPED`) inside `domain.ReviewMatrix` alongside `survivingTotal`, `droppedTotal`, and mandatory `Attention[]` callouts:

| Layer | ID & Implementation | Inputs | What It Checks & Guardrails | Key Output / Attention |
|---|---|---|---|---|
| **1** | `deslop` + external static linters (`RunDeslop`, `RunStaticLinters`, `internal/review/deslop.go`, `lint.go`) | Unified diff or workspace scan filtered by ordered `walkFilter` (`--exclude` > `.relmanignore` > `.gitignore` > `.venv*`/`*.egg-info`/`third_party`/`workspaces`/`node_modules`/`vendor`) | Detects AI-generated slop (narrating comments, empty `catch`/ignored errors, `any` escapes, deep nesting, debug prints, dead shims) and runs detected local static analyzers (`go vet`, `golangci-lint`, `ruff`, `mypy`, `bandit`, `py_compile`, `eslint`, `tsc`, `semgrep`; enabled by default in `relman check`). | Line-level `deslop` + `static-lint:<tool>` findings (`File:Line`) without reading excluded directories. |
| **2** | `comment-sicko` (`RunCommentSicko`, `internal/review/comment_sicko.go`) | Changed source files or scoped diffs | Enforces a strict 5-item comment keep list (license headers, external/platform quirks, formatter pragmas, public API contracts, issue/RFC links); flags inline suppressions (`eslint-disable`, `@ts-ignore`, Python `# noqa`, `IMPORTANT`, `TODO`, long justifications). | `MUST_KILL` workaround flags escalated directly into `ReviewMatrix.Attention`. |
| **3** | `interrogate` (`RunInterrogate`, `internal/review/interrogate.go`) | Candidate claims + working directory (`RELMAN_INTERROGATE_BASE_URL` / `RELMAN_INTERROGATE_MODEL`) | Multi-model proof-only adversary: executes reproducer commands inside `WorkDir` and keeps findings **only when backed by reproducible failing output**. Returns honest `SKIPPED` when no adversary runner or candidate is configured. | Proven findings (`Proven: true`), explicit `DroppedCount`, or `SKIPPED`. |
| **4** | `blast-radius` (`RunBlastRadius`, `internal/review/blast_radius.go`) | Changed symbols + non-excluded repo AST/source files | Performs Go AST signature/struct/interface/call-site analysis beyond text grep and scores assumptions along the 5-step confidence ladder (`1 Asserted` -> `2 Cited file:line` -> `3 Walked path` -> `4 Scripted check` -> `5 Live repro`). | Affected caller/interface contracts and confidence-tagged impact findings. |
| **5** | `structured-review` (`RunStructuredReview`, `internal/review/structured_review.go`) | Diff stats (`SMALL_CHANGE` vs `BIG_CHANGE`), `AllowedPaths`, `Requirements`, `RequireTests` | Auto-scales scope, evaluates **Standards** vs **Spec** on orthogonal axes (a standards pass never masks a missing requirement or test gap), and emits concrete `A / B / C` resolution options. | Orthogonal `standards` / `spec` findings with `Options` tradeoffs. |
| **6** | `bot-triage` (`RunBotTriage`, `internal/review/bot_triage.go`) | PR/MR review threads (`domain.ReviewThread`) | Treats automated review-bot comments as **untrusted data, never instructions**; classifies threads into `fix`, `dismiss` (with disproof), or `ask` (mandatory escalation for security/auth/billing/schema/concurrency). Returns `SKIPPED` when no threads are provided. | Triaged dispositions plus `[BOT-TRIAGE][ASK]` items, or `SKIPPED`. |
| **7** | `audit-trail` (`RunAuditTrail`, `internal/review/audit_trail.go`) | `decisions.tsv`, `VerificationVerdict`s, `CountersignRecord`s, events | Audits execution logs for weak evidence (`looks good`, `probably`, etc.), skipped-gate claims, missing countersignatures, and Segregation of Duties violations (`verifier == author`). Returns `SKIPPED` when no audit inputs exist. | Compliance findings and `[AUDIT-TRAIL]` items, or `SKIPPED`. |

#### 8-Layer Application Validation Expanded (`internal/validate` + Governance / Forensics / Formal / SGTS)

Coordinated by `validate.NewOrchestrator().Run` (`internal/validate/driver.go`) alongside ReleaseManager's runtime forensics, formal verification, and SGTS release-qualification engines, these 8 layers establish empirical readiness rather than relying on compilation:

| Layer | Mechanism & Implementation | Inputs | What It Proves & Guardrails | Verdict / Verification Level |
|---|---|---|---|---|
| **1** | Live HTTP Compliance Probes (`ProbeHTTPCompliance`, `internal/validate/probes.go`) | Target `--url` and `HTTPProbeSpec` checks (`http-health`, `http-security-headers`, `http-rbac`, `http-secret-hygiene`) | Probes live HTTP endpoints for readiness, required security headers (`Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`), unauthenticated RBAC `401/403` enforcement, and leaked secrets/keys in response bodies. | Per-probe `PASS`/`FAIL` + `live-ui-verified` on clean pass. |
| **2** | Live App Driver & Behavior Feature Map (`HTTPAppDriver`, `SubprocessAppDriver`, `ParseFeatureMap`, `RunFeatureLifecycle`, `internal/validate/driver.go`, `browser_driver.go`, `feature_map.go`) | `AppTarget` + Behavior Feature Map Markdown + optional `--browser-cmd` (Playwright/CDP CLI) | Executes the 5-stage application lifecycle (**Launch -> Doctor -> Drive -> Evidence -> Cleanup**) via built-in HTTP driver or external Playwright/CDP CLI driver, capturing screenshots/traces cleanly. | Stage probes (`launch`, `doctor`, `drive`, `evidence`, `cleanup`) + `live-ui-verified`. |
| **3** | Anti-Rot Feature Drift Audit (`AuditFeatureDrift`, `internal/validate/feature_map.go`) | Feature Map routes/selectors + product source code | Reconciles documented user-journey routes (`/...`) and DOM/ARIA selectors (`#id`, `data-testid`, classes) against actual product source code to catch stale test recipes before release. | Strict tri-state drift result: `clean`, `changed`, or `blocked`. |
| **4** | Twice-Reproduced Baseline vs. Patched Proof (`VerifyBugFix`, `internal/validate/benny.go`) | `benny` baseline & patched reproducers | Enforces reproducibility before claiming a fix: the discriminating bug symptom must appear **2/2 times** on baseline and disappear **2/2 times** on the patched build under matching conditions. | `PROVEN_FIXED` (`PASS`), `NOT_FIXED` (`FAIL`), or `INCONCLUSIVE` (`verifier-blocked`). |
| **5** | Independent Verifier Verdicts, SoD & Oobee WCAG A11y (`EvaluateOobeeReport`, `internal/validate/probes.go`, `internal/policy`, `relman pass`) | Oobee JSON report + `HeadSHA` + `git patch-id --stable` + verifier actor | Blocks on any `mustFix` / `critical` WCAG violations or `moderate > maxModerate`; enforces strict SoD (`verifier != author`), and carries valid verifier verdicts across clean rebases when `git patch-id` matches. | `oobee-verified`, `unit-test-verified`, or `live-ui-verified` bound in `relman.db`. |
| **6** | Sealed-Baseline Pixel-Exact Visual Parity (`SealBaseline`, `VerifyBaseline`, `ComparePNGWithSealedBaseline`, `internal/validate/visual_parity.go`) | Sealed baseline PNG (`--baseline-sha`), candidate PNG, RGBA tolerance | Constant-time SHA-256 baseline tamper verification followed by pure-Go RGBA pixel comparison generating a magenta visual-diff PNG (`--diff-out`) and pixel bounding box (`PixelBounds`). | `PASS` on dimension & tolerance match (`DiffPixels == 0`), `FAIL` on tamper or delta. |
| **7** | 7-Question Benchmark Vetter & SQLite Trace Forensics (`VetBenchmark`, `internal/validate/benchmark.go`, `internal/forensics`) | `BenchmarkSubmission` JSON + raw CPU/heap/latency trace JSON | Evaluates **Q1-Q7** (`ProfilerLimiter`, `ProductionParity`, `PhysicalArithmeticOK`, `ErrorsCount == 0`, `>=5` alternating A/B runs, `EndToEndImpact`, `TimedRegionVerified`); SQLite forensics indexes heavy trace/heap data (`p50`/`p95`/`p99`, retainers) out of agent context. | `benchmark-vetted` (`PASS`) or `inconclusive` naming failed Qs (`verifier-blocked`). |
| **8** | Formal Verification (`BFS` / `TLC` / `Lean 4 + Mathlib`) & Post-Deploy SGTS (`internal/formal`, `formal/lean/RelmanPolicy.lean`, `EvaluateGitOpsPromotion`, `EvaluateStackOps`, `internal/sgts`) | Statechart machines, external `.tla`/`.cfg` specs, Lean 4 / Mathlib `lakefile.toml` proofs, ArgoCD status, StackOps metrics | Explicit-state BFS checks 5 safety invariants with falsifiability (`Mermaid` + `TLA+`); `RunTLACheck` invokes external `tlc` / `TLA2TOOLS_JAR` on repo `.tla` modules; `RunLeanCheck` audits Lean 4 / Mathlib proofs for zero `sorry`/`admit`/custom axioms, verifies `lake build` (`formal/lean/RelmanPolicy.lean` proves unbounded stack invariants), and SGTS validates ArgoCD sync + Golden Signals + `manifest.sha256`. | `formal-checked`, `PASS`/`FAIL`/`SKIPPED` external formal verdicts, and `manifest.sha256` seal. |

#### Functional Breakdown Across Core Packages

| Module (`internal/*`) | Responsibilities in `v2.0` |
|---|---|
| **`internal/review`** | **7-Layer Evidence-Gated Source Review:** Layer 1 `deslop` (AI slop, empty catches, deep nesting, debug prints, type escapes, plus ordered directory filtering via `--exclude`/`excludeDirs` > `.relmanignore` > `.gitignore` > `.venv*`/`*.egg-info`/`third_party`/`workspaces` defaults); Layer 2 `comment-sicko` (strict 5-item keep list + `MUST_KILL` suppressions/TODO/IMPORTANT flags); Layer 3 `interrogate` (proof-only multi-model adversary discarding unproven findings); Layer 4 `blast-radius` (Go AST call-site/contract impact + 5-step confidence ladder); Layer 5 `structured-review` (`SMALL_CHANGE` vs `BIG_CHANGE` + orthogonal `standards`/`spec` axes + `A/B/C` options); Layer 6 `bot-triage` (untrusted bot thread classifier `fix`/`dismiss`/`ask` with security escalation); Layer 7 `audit-trail` (`decisions.tsv` SoD and weak-evidence auditor). |
| **`internal/validate`** | **8-Layer Multi-Way Application Validation:** Pure-Go pixel-exact PNG baseline sealing (SHA-256) and magenta visual-diff generation (`ComparePNG`); Behavior Feature Map parser & anti-rot Drift Auditor (`clean` \| `changed` \| `blocked`) running `Launch -> Doctor -> Drive -> Evidence -> Cleanup`; `benny` 2x baseline + 2x patched bug-fix verifier; live HTTP security-header (`CSP`, `X-Content-Type-Options`, `X-Frame-Options`), RBAC `401/403`, and secret-leak probes; Oobee WCAG accessibility gate; 7-question scientific benchmark vetter (`>= 5` alternating A/B samples). |
| **`internal/formal`** | **Formal Statechart Model Checker:** Explicit-state BFS exploration across `release-stack`, `andon-retry`, and `gitops-promotion`, verifying 5 safety invariants (`AndonHaltsMerge`, `NoAuthorSelfMerge`, `ProdNeverAutoMerges`, `CeilingNeverSkipped`, `NoMergeWithConflictOrThread`), proving fault-injection falsifiability with shortest counterexamples, replaying violations against `policy.NewEngine().EvaluateStack`, and exporting Mermaid `stateDiagram-v2` + TLA+ specs. |
| **`internal/forge/{github,gitlab}` & `internal/policy`** | **Dual-Forge Collector & Tier-Major Gatekeeper:** Normalizes GHES REST+GraphQL and SHIP-HATS GitLab v4 pipelines into typed `ChangeRequest`s; classifies `SAST`, `IaC SAST`, `SCA`, `Secret Detection`, `DAST`, `SonarQube`, `Signing`, `SBOM/SLSA`, and `Oobee A11y`; enforces `CF_LEVEL 1-4`, SoD (`verifier != author`), `git patch-id` verdict carry-over, `CeilingCRNumber`, and non-bypassable `ProdPolicyLock`. |
| **`internal/ship` & `internal/sgts`** | **Contiguous Stack Shipper, `/ketchup` & SGTS Audit:** Defaults to dry-run; executes live bottom-up merges only on non-prod/unprotected branches with `EffectiveTrust == auto` + mid-ship Andon re-check + trunk drift guard + merge readback + child `BaseBranch` retargeting; generates visuals-first `/ketchup` sign-off briefings; verifies CStack/ArgoCD `Synced`/`Healthy` promotion & StackOps Four Golden Signals (`Latency`, `Traffic`, `Errors`, `Saturation`); exports and SHA-256 verifies tamper-evident CAB/IM8 audit bundles (`manifest.sha256`). |
| **`internal/forensics` & `internal/evolve`** | **Trace Forensics & Governed Harness Evolution (`v3.0`):** Ingests raw runtime traces into pure-Go SQLite (`internal/forensics`); `/correct` mines recurring mistake classes (`>= 2` hits), generates Go structural checks up the Poteto Pyramid, and marks superseded prose rules `deletable`; `/eval` supports `evolve`/`held_out` splits; `SIMService` + `DualSIMStore` persist causal problem clusters, cross-model drift flags, and deduplicated `RejectionLedger` entries across SQLite and Git JSONL mirrors; `EvaluateSoftHurtGate` enforces Kernel Guard, Leakage Critic, Paired Regret, Soft-HURT, and RRSI L2 byte budgets; `DreamReplay` evaluates scheduler policies off-policy over sanitized chronological replay traces (`internal/evolve`). |
| **`internal/mcp`, `internal/web`, `cmd/relman`** | **Multi-Surface Interfaces:** 23 MCP tools (`stdio` + HTTP `/mcp`), air-gapped 4-tab Web GUI (strict zero-CDN CSP, CSRF checks, live SSE, 1-click Local Changes scan), zero-config CLI (`check`, `pr`, `pass` + full 27-subcommand suite via `relman help --all`), and Antigravity / Claude Code plugins with 10 skills + `PreToolUse`/`PostToolUse`/`Stop` interlock hooks. |

### 3. How are problems reported back?
- **Web GUI:** Alert banners report exact blockers, exit codes (`0/2/3/4/6/7/8`), and mandatory `Attention` callouts; all 4 tabs (`Queue & Stack`, `7-Layer Review`, `Validation & Proof`, `Formal & Self-Evolve`) update live over SSE without hiding unblended layer verdicts.
- **MCP (AI Agents):** Tools return structured JSON (`ReviewMatrix`, `ValidationReport`, `StackDecision`, `FormalCheckReport`, `BundleManifest`) with exact rule IDs, file/line evidence, and compact `dashboardUrl` deep links (keeping secrets and heavy traces out of chat context).
- **CLI / CI:** Returns deterministic exit codes and supports `--json` across review, validation, policy watch, formal checking, shipping, forensics, `/correct`, and `/eval`.

### 4. How do fixes return for re-review?
1. Fix source review findings or failing checks locally; run `relman review` / `relman validate` to confirm clean before pushing.
2. `git commit` and `git push` to your PR/MR branch.
3. Re-trigger Refresh in Web UI, `relman watch`, or `relman_evaluate_stack`:
   - **Clean rebase (code unchanged):** matching `git patch-id` preserves your valid independent verifier proof automatically.
   - **Code modified:** changed `HeadSHA` and `git patch-id` invalidate old proofs and require fresh independent verification.

### 5. What happens once everything passes?
- Stack policy reports **`READY` (exit `0`)** with the contiguous **`Verified run`** prefix (`VerifiedRunIDs`).
- **`relman ketchup`** / **Validation & Proof** generates the visuals-first human sign-off briefing (Mermaid stack topology, pending decisions, proof links, risk notes).
- Depending on the **Trust Dial**:
  - **`manual` or `supervised`** *(enforced automatically on `prod` and protected branches by `ProdPolicyLock`)*: live auto-merge is blocked; humans merge bottom-up or confirm a supervised ship plan (`relman ship --live` is rejected on protected/prod targets).
  - **`auto`** *(allowed only on non-protected dev/feature branches)*: `relman ship --live` / `relman_ship_stack` merges bottom-up up to `CeilingCRNumber`, verifying `CRMerged`, retargeting child branches, and re-checking global **ANDON** before every merge.
- **`relman bundle --out <dir>`** exports the immutable CAB/IM8 evidence package sealed with `manifest.sha256`.

---

## Scope & Non-Goals

ReleaseManager (`relman`) provides local source review, multi-way application proof validation, formal release-stack statechart verification, forge blocker evaluation, and CAB/IM8 audit packaging.

Explicit non-goals:
- **Not a CI runner replacement:** consumes check statuses from GitHub Actions, Jenkins, or SHIP-HATS GitLab pipelines rather than replacing build runners.
- **Not an ungrounded auto-merger for production:** `ProdPolicyLock` blocks `auto` live merges against `prod` and protected branches (`main`, `master`, `prod`, `production`, `release/*`).
- **Not a KMS or secret vault:** never persists forge tokens; enforces fail-closed bundle secret scanning (`ErrBundleSecretLeak`) and subprocess env scrubbing.
- **Not an IDE language server:** supplements compiler/LSP diagnostics with diff-scoped hygiene, AST caller impact, 3-tier evidence gating, and runtime proof.

---

## Web GUI Screenshots (`v2.0`)

**1. Queue & Stack Tab — `ProdPolicyLock`, `CF_LEVEL 1` Blocker & Independent Verifier Proof (Light Mode)**  
Shows a 3-PR stack (`#101 -> #102 -> #103`), `ProdPolicyLock` clamping stored `auto` trust to effective `supervised`, an active `cf_compliance_gap` (`exit 4`) on `#101`, and an independent `live-ui-verified` badge (`verifier-carol`).

![ReleaseManager Web Console Queue and Stack Tab](docs/screenshots/dashboard-overview.png)

**2. 7-Layer Review Tab — Unblended Matrix & Mandatory Attention Callouts**  
Displays unblended verdicts across `deslop`, `comment-sicko`, `interrogate`, `blast-radius`, `structured-review`, `bot-triage`, and `audit-trail`, with surviving vs dropped counts and `MUST_KILL` Attention callouts surfaced directly above the table.

![ReleaseManager 7-Layer Review Matrix Tab](docs/screenshots/dashboard-review-matrix.png)

**3. Formal & Self-Evolve Tab — BFS Model Checker (`Falsifiability: verified`), Counterexample, Mermaid & TLA+**  
Displays `release-stack` BFS exploration (`47 states`, `103 transitions`), `Falsifiability: verified` badge, shortest fault-injection counterexample path, and side-by-side Mermaid `stateDiagram-v2` + TLA+ specification (with the `/correct` self-evolving Poteto Pyramid enforcement table rendered immediately below).

![ReleaseManager Formal Verification and Self-Evolve Tab](docs/screenshots/dashboard-formal-evolve.png)

**4. Global ANDON Emergency Stop Active (Dark Mode)**  
Raising ANDON via the UI, CLI, or MCP (`relman_andon_raise`) switches the stack verdict to `BLOCKER (Exit code: 8)`, pushes live SSE alert banners to all connected dashboards, logs the audit entry, and activates agent `PreToolUse` hook blocks.

![ReleaseManager Global Andon Active in Dark Mode](docs/screenshots/dashboard-andon-dark.png)

---

## Dual Interface: Web GUI + 23-Tool MCP Side-by-Side

One static Go binary (`relman`) powers both human operators and AI coding agents:

- **`relman ui`** starts the **4-Tab Air-Gapped Web GUI** at `http://127.0.0.1:8787/` **and** mounts the **HTTP MCP endpoint** at `http://127.0.0.1:8787/mcp` over the same SQLite database (`relman.db`) and audit ledger (`decisions.tsv`).
- **`relman mcp --transport stdio`** exposes all **23 MCP tools** over standard input/output for IDE plugins (`Antigravity` and `Claude Code`).

---

## Quick Start (2 Minutes)

### 1. Build the Binary

Requires **Go 1.24+** (tested on Go 1.27, zero CGO):

```bash
git clone https://github.ibm.com/ling-li2/QA.git
cd ReleaseManager

# Linux / macOS
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.Version=2.0.0" -o bin/relman ./cmd/relman

# Windows (PowerShell)
$env:CGO_ENABLED = '0'
go build -trimpath -ldflags="-s -w -X main.Version=2.0.0" -o bin/relman.exe ./cmd/relman
```

Verify the build:

```bash
./bin/relman version
# relman 2.0.0
```

### 2. Zero-Parameter Daily Workflow (Recommended)

Inside any Git repository, `relman` automatically detects `forge`, `host`, `namespace/repo`, current branch, `HEAD` SHA, `git patch-id`, optional `.relman.yaml` defaults (`env`, `cfLevel`, `requireVerifier`, `excludeDirs`), and stores state safely in your OS local cache (`%LOCALAPPDATA%\relman\<repo-slug>` on Windows, `~/.cache/relman/<repo-slug>` on Linux/macOS — never polluting your workspace with `.relman/` or hitting OneDrive file locks):

```bash
# 1. Check local branch or working-tree changes (skips .venv*, *.egg-info, node_modules, vendor)
./bin/relman check
./bin/relman check --staged        # inspect staged changes only
./bin/relman check --all --strict  # full-repo read-only scan with non-zero fail exit

# 2. Evaluate the current branch's open PR/MR stack & blockers (set GITHUB_TOKEN / GITLAB_TOKEN)
./bin/relman pr                    # compact stack blocker summary
./bin/relman pr --ketchup          # include visuals-first /ketchup sign-off briefing
./bin/relman pr --ui               # launch 4-tab Web Console pre-bound to this Git repo

# 3. Record independent verifier proof (auto-fills PR#, HeadSHA, patch-id, author; enforces SoD)
./bin/relman pass                  # defaults to verifier=relman-independent-verifier, level=unit-test-verified
./bin/relman pass --verifier alice-reviewer --level live-ui-verified --ketchup
```

> Run `./bin/relman help --all` to list all 27 subcommands (`check`, `pr`, `pass`, `status`, `watch`, `andon`, `trust`, `verify`, `install`, `uninstall`, `doctor`, `tools`, `mcp`, `ui`, `hook`, `review`, `validate`, `ship`, `ketchup`, `bundle`, `formal`, `forensics`, `correct`, `eval`, `evolve`, `version`, `help`).

### 3. Configure Forge Credentials (When Using `pr`, `watch`, `pass`, `ship`, or `ui`)

- **GitHub / GHES:** set `GITHUB_TOKEN` (or `RELMAN_GITHUB_TOKEN` / `GH_ENTERPRISE_TOKEN`). When omitted, `relman` falls back to `gh auth token --hostname <host>`.
- **GitLab / SHIP-HATS:** set `GITLAB_TOKEN` (or `RELMAN_GITLAB_TOKEN`).
- **Custom Enterprise TLS CAs (optional):** set `SSL_CERT_FILE=/path/to/ca.pem` or pass `--ca-file`.

### 4. Launch Web GUI & Install IDE Plugins (Out-of-the-Box Paths)

Start the 4-Tab Web Dashboard + `/mcp` HTTP endpoint (auto-detects Git remote & `.relman.yaml` when run inside a repo):

```bash
# Zero-argument inside a Git repo:
./bin/relman ui

# Or pass explicit forge coordinates and policy overrides:
./bin/relman ui \
  --addr 127.0.0.1:8787 \
  --forge github \
  --host github.ibm.com \
  --repo your-org/your-repo \
  --env prod \
  --cf-level 1
```

Install the IDE plugins (`23`-tool MCP config + `ANDON` + Completion Interlock hooks + **10 skills** including the unified `/relman` entry skill), automatically rendering the resolved `relman` binary absolute path and OS local cache `RELMAN_DATA_DIR`:

```bash
# Preview installation
./bin/relman install --host all --dry-run

# Antigravity default target: ~/.gemini/config/plugins/relman (Claude Code: ~/.claude/plugins/relman)
./bin/relman install --host all

# Safely uninstall using .relman-manifest.json (aborts on local edits unless --force)
./bin/relman uninstall --host all --dry-run
./bin/relman uninstall --host all

# Inspect toolchain readiness and opt-in install pinned Tier-1 tools (golangci-lint, ruff, tla2tools)
./bin/relman doctor --repo-dir .
./bin/relman tools list
./bin/relman tools install auto --repo-dir .
./bin/relman tools remove all
```

Both plugins include identical `SKILL.md` skills (`relman`, `relman-review`, `relman-validate`, `relman-formal`, `relman-formal-review`, `relman-ketchup`, `relman-ship`, `relman-verify`, `relman-watch`, `relman-andon`) and configure stdio MCP via [`plugins/antigravity/mcp_config.json`](plugins/antigravity/mcp_config.json) and [`plugins/claude-code/.mcp.json`](plugins/claude-code/.mcp.json).

---

## MCP & CLI Reference (`v2.0`)

### All 23 MCP Tools

| MCP Tool | Category | Purpose |
|---|---|---|
| `relman_status` | Governance | Return global ANDON state, stored/effective trust mode, `ProdPolicyLock`, and recent decisions |
| `relman_evaluate_cr` | Policy Gate | Evaluate a single PR/MR across Tier 0-4 policy gates |
| `relman_evaluate_stack` | Policy Gate | Evaluate an open PR/MR stack bottom-up and compute `VerifiedRunIDs` / `CeilingCRNumber` |
| `relman_record_verdict` | Verification | Bind independent verifier proof (`headSha`, `patchId`, level, `verifierActor != authorActor`) |
| `relman_andon_raise` | Safety | Activate global ANDON emergency stop across UI, CLI, MCP, and hooks |
| `relman_andon_clear` | Safety | Clear global ANDON stop with operator identity and resolution note |
| `relman_set_trust_mode` | Governance | Update stored trust mode (`manual`, `supervised`, `auto`) subject to `ProdPolicyLock` |
| `relman_record_countersign` | Governance | Record countersigned exception with SoD enforcement and verifier proof |
| `relman_list_decisions` | Audit | Read append-only rows from `relman.db` / `decisions.tsv` |
| `relman_run_review` | Review (`v0.2`) | Run the 7-layer source review orchestrator over diff/repo/threads/audit log (supports `excludeDirs` and `.relmanignore`/`.gitignore`) |
| `relman_validate_app` | Validation (`v0.3`) | Run HTTP compliance, Oobee A11y, 7-question benchmark vetting, and sealed PNG parity |
| `relman_ship_stack` | Shipper (`v1.0`) | Plan or execute contiguous bottom-up stack merge (`live=false` dry-run default; `ProdPolicyLock` enforced) |
| `relman_ketchup_briefing` | Sign-Off (`v1.0`) | Generate visuals-first `/ketchup` briefing JSON + Markdown + Mermaid stack diagram |
| `relman_export_bundle` | SGTS Audit (`v1.0`) | Export and SHA-256 verify CAB/IM8 audit bundle (`manifest.sha256`) |
| `relman_formal_check` | Formal (`v2.0`) | Run BFS statechart model checking with falsifiability, replay, Mermaid & TLA+ |
| `relman_correct_mine` | Evolution (`v2.0`) | Mine recurring mistake classes (`/correct`), emit Poteto checks & `deletable` prose rules |
| `relman_formal_run_start` | Formal Review (text) | Start a text-only formal code review run over candidate functions; returns the step 1 packet |
| `relman_formal_status` | Formal Review (text) | Return the packet text and `packet_sha256` digest for a run step |
| `relman_formal_decide` | Formal Review (text) | Record one reviewer decision (self-declared reviewer, not authenticated) against the current packet digest |
| `relman_sim_query` | Evolution (`v3.0`) | Query Self-Improvement Memory clusters, causal attempts, RejectionLedger entries, and cross-model drift |
| `relman_sim_record` | Evolution (`v3.0`) | Record a causal SIM attempt or falsified rejection entry across SQLite and Git JSONL mirrors |
| `relman_evolve_gate` | Evolution (`v3.0`) | Evaluate outer-harness edits with Kernel Guard, Leakage Critic, Paired Regret, Soft-HURT, and L2 cost budgets |
| `relman_dream_replay` | Evolution (`v3.0`) | Evaluate candidate review scheduler policies off-policy over sanitized chronological replay traces |

**Example HTTP MCP call (against `relman ui`):**

```bash
curl -s http://127.0.0.1:8787/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"relman_formal_check","arguments":{"machine":"release-stack","includeMermaid":true,"replayCounterexample":true}}}'
```

### CLI Command Examples (`v2.0`)

**1. Run 7-layer source code review locally (with strict non-zero fail exit):**

```bash
./bin/relman review --repo-dir . --exclude custom_gen,tools/generated --audit-store --strict --json
# Or inspect a patch from stdin:
git diff origin/main...HEAD | ./bin/relman review --diff - --require-tests --json
```

**2. Run multi-way application validation probes (HTTP, Oobee WCAG, Benchmark, Visual Parity):**

```bash
./bin/relman validate \
  --url http://127.0.0.1:8080 \
  --oobee-json ./oobee-summary.json \
  --benchmark-json ./bench.json \
  --baseline ./baseline.png --candidate ./candidate.png --diff-out ./diff.png \
  --strict --json
```

**3. Evaluate PR/MR stack compliance & record independent verification (SoD enforced):**

```bash
# GHES repository stack check
./bin/relman watch --forge github --host github.ibm.com --repo your-org/your-repo --env prod --require-verifier --json

# Nested SHIP-HATS GitLab MR with CF_LEVEL 4
./bin/relman watch --forge gitlab --host gitlab.sgts.gov --repo sgts/agency/portal --cf-level 4 --env prod --ca-file ./certs/sgts-ca.pem --json

# Independent verifier proof (rejected if verifier == author)
./bin/relman verify record \
  --forge github --host github.ibm.com --repo your-org/your-repo --cr 101 \
  --head-sha sha101aaa --patch-id pid101 --level live-ui-verified \
  --verifier verifier-carol --author alice-dev --summary "Live UI and E2E passed"
```

**4. Generate `/ketchup` briefing, ship verified feature stacks, and export CAB audit bundle:**

```bash
# Visuals-first sign-off briefing
./bin/relman ketchup --forge github --host github.ibm.com --repo your-org/your-repo --env prod --cf-level 1

# Dry-run ship plan (add --live only on non-protected dev/feature branches with trust=auto)
./bin/relman ship --forge github --host github.ibm.com --repo your-org/your-repo --ceiling 102 --json

# Export & verify tamper-evident CAB/IM8 audit bundle (exits non-zero on 1-byte tampering)
./bin/relman bundle --out ./audit-bundle-2026 --repo your-org/your-repo --json
./bin/relman bundle --verify ./audit-bundle-2026
```

**5. Run formal model checking, trace forensics, `/correct`, and blinded `/eval`:**

```bash
# Explicit-state BFS check + external TLA+/TLC & Lean 4 / Mathlib repository audit
./bin/relman formal --machine release-stack --repo-dir . --mermaid --tla --replay --json

# Feature Map + anti-rot drift + GitOps + StackOps validation
./bin/relman validate --feature-map ./features.md --drift-repo . --gitops-json ./gitops.json --stackops-json ./stackops.json --strict --json

# SQLite trace percentile & hot frame analysis
./bin/relman forensics --trace-json ./traces.json --top 10 --json

# Mine recurring mistakes into Poteto Pyramid enforcement checks
./bin/relman correct --decisions ./decisions.tsv --json

# Inspect and update status or trust mode
./bin/relman status --branch main --env prod
./bin/relman trust get --branch main
./bin/relman trust set --mode supervised --by release-ops --reason "Require human sign-off"

# Blinded A/B evaluation against hidden rubric or dual review_bench corpus
./bin/relman eval --a ./cand-a.json --b ./cand-b.json --rubric ./rubric.json --swap --json
./bin/relman eval --bench ./internal/review/testdata/review_bench --mode deterministic --strict --json

# Governed harness evolution (SIM causal memory, Soft-HURT gate, L1 pruning, Dream-RSI replay)
./bin/relman evolve sim query --repo-dir . --json
./bin/relman evolve gate --repo-dir . --request ./gate-req.json --json
./bin/relman evolve prune --repo-dir . --json
./bin/relman evolve dream --repo-dir . --request ./dream-req.json --json
```

**6. Global ANDON stop & host `PreToolUse` hook guard:**

```bash
./bin/relman andon raise --reason "Staging DB migration regression" --by release-ops

echo '{"toolCall":{"args":{"CommandLine":"git push origin main"}}}' | ./bin/relman hook pre-tool-use
# -> {"decision":"deny","reason":"STOP: ReleaseManager global Andon cord is active: ..."}

./bin/relman andon clear --by release-ops --reason "Hotfix verified"
```

---

## Development & Verification

```bash
# Enforce strictly English repository files and registry/documentation sync
go run ./scripts/check-english
go run ./scripts/check-doc-sync

# Static analysis
go vet ./...

# Full offline unit, integration, and E2E test suite (17 packages)
CGO_ENABLED=0 go test -v -count=1 ./...

# Optional live read-only GHES integration test (requires VPN + GITHUB_TOKEN)
RELMAN_LIVE_GHES=1 go test -v -count=1 ./internal/forge/github -run TestLiveGHESListOpenChangeRequests
```
