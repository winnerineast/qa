# QA Monorepo Architecture Charter

This document defines the non-overlapping responsibility boundaries between **TestAgent (`packages/testagent`)** and **ReleaseManager (`packages/relman`)** inside the unified `QA` monorepo. Every new feature, probe, rule, or research-paper mechanism MUST pass this architecture before implementation.

---

## 1. Block-Diagonal Axiomatic `FR-DP` Matrix (Zero Coupling)

Functional Requirements (`FR1`-`FR6`) map cleanly to a single Design Parameter (`DP1: testagent` or `DP2: relman`), forming a decoupled block-diagonal matrix:

| FR | Capability Domain | Sole Owner (`DP`) | Hard Boundary |
|---|---|---|---|
| **FR1** | **Sandboxed Execution & Live App/UI Probing** (test runners, Streamlit/Gradio/Web servers, Playwright `FeatureMap`, user simulation, local `T0/T1` vision, sandbox `FixLoop`) | `packages/testagent` (`DP1`) | Anything that clones a throwaway sandbox and executes the target application lives here |
| **FR2** | **Polyglot Whole-Repo Architecture & Benchmark Factory** (Tree-sitter `ArchMap`, `FR-DP` matrix, `verify_refactor`, RAG/Agent benchmark execution, `Soft-HURT`/McNemar/bootstrap, leakage screen) | `packages/testagent` (`DP1`) | Any calculation evaluating the target product's architecture or empirical benchmark metrics lives here |
| **FR3** | **4-Tier Data Sovereignty & Privacy Gateway** (`T0_LOCAL` -> `T3_PUBLIC` `PermissionMatrix`, Presidio/AST redaction, `TokenVault` pseudonymization/rehydration, `EgressGuard`) | `packages/testagent` (`DP1`) | Sole safe egress path when sensitive source code must be redacted before calling `T2/T3` models |
| **FR4** | **Diff-Scoped Code Review & Formal Verification** (7-layer diff review: `deslop`, `comment-sicko`, `interrogate`, diff `blast-radius`, `structured-review`, `bot-triage`, `audit-trail`, `.relman.allow`, BFS/TLA+/Lean 4 formal review) | `packages/relman` (`DP2`) | Sole diff reviewer and formal verifier; `arch_slop` remains scoped to Go AST / diff checks |
| **FR5** | **PR/MR Stack Policy, SGTS/IM8 Compliance & Release Shipping** (GHES/GitLab forge adapters, Tier 0-4 policy, `CF_LEVEL 1-4`, SoD, `git patch-id`, `ProdPolicyLock`, ANDON, IDE hooks interlock, SGTS/CAB audit bundles) | `packages/relman` (`DP2`) | Sole release gatekeeper, merge shipper, and compliance sealer |
| **FR6** | **Unified Harness Evolution Brain & Human Console** (Global `SIMService`, `RejectionLedger`, Poteto Pyramid `/correct`, `DreamReplay`, `relman ui` Web Dashboard, `/ketchup` sign-off) | `packages/relman` (`DP2`) | Single organizational evolution ledger and human release sign-off surface |

```text
                                          DP1: packages/testagent    DP2: packages/relman
FR1: Sandboxed Exec & Live UI/Vision                 X                        .
FR2: Polyglot Arch & Benchmark Factory               X                        .
FR3: 4-Tier Privacy Sovereignty Gateway              X                        .
FR4: Diff Code Review & Formal Verification          .                        X
FR5: PR/MR Policy, SGTS/IM8 & Shipping               .                        X
FR6: Unified Evolution Brain & Web Console           .                        X
```

---

## 2. Dependency DAG & Three Deployment Profiles

```mermaid
flowchart LR
    subgraph Lab["DP1: packages/testagent (Python Sovereign Lab)"]
        T1["FR1: Sandbox + Playwright UI + Vision"]
        T2["FR2: Polyglot ArchMap + Bench Factory"]
        T3["FR3: 4-Tier Privacy Gateway (TokenVault)"]
    end

    subgraph Contracts["contracts/ (Versioned Zero-Content SSOT)"]
        C1["proof-receipt.v1.schema.json"]
        C2["gateway-ask.v1.schema.json"]
    end

    subgraph Gate["DP2: packages/relman (Go Control Plane, CGO_ENABLED=0)"]
        R1["FR4: 7-Layer Diff Review + TLA+/Lean 4"]
        R2["FR5: Tier 0-4 Policy + SGTS/IM8 + ANDON"]
        R3["FR6: Unified SIM/Dream-RSI + relman ui"]
    end

    Lab -->|"Produces signed receipt\n(Lab-Only stops here)"| C1
    C1 -.->|"Optional consumption\n(Gate-Only consumes offline JSON;\nFull-Suite invokes live)"| R2
    R1 -.->|"Optional M2 T2/T3 proxy\n(Never required at build/CI)"| C2
    C2 -.->|"Delegates local redaction"| T3
```

### Hard DAG Invariants
1. **`packages/testagent` is a strict leaf**: It MUST NEVER import, invoke, or depend on `relman` or Forge/PR/shipping concepts. Lab-Only users get 100% of `testagent` with zero Go dependency.
2. **`packages/relman` builds and runs standalone**: `packages/relman/go.mod` MUST keep a minimal direct dependency footprint (currently 1 direct module: `modernc.org/sqlite`, `CGO_ENABLED=0`) and MUST NEVER require Python or `packages/testagent` at compile time, in `go test`, or in air-gapped Gate-Only CI.
3. **All cross-engine interaction crosses `contracts/`**: Data exchange uses strictly versioned, zero-content JSON contracts (`proof-receipt.v1`, `gateway-ask.v1`).

---

## 3. The 3-Question Routing Law

Before writing any new module, probe, MCP tool, or paper-inspired mechanism, evaluate these three questions in order:

1. **Q1**: Does it execute target code in a throwaway sandbox, drive a browser/UI, run a benchmark dataset, analyze polyglot whole-repo `FR-DP` entropy, or redact source code for external `T2/T3` models?
   -> **Put it in `packages/testagent`**. Prohibited in `packages/relman`.
2. **Q2**: Does it review a Git diff/PR threads, run formal statechart/TLA+/Lean checks, evaluate Forge PR/MR stack gates, enforce hooks/ANDON/SoD/SGTS compliance, or drive harness rule evolution (`/correct`, `SIM`, `DreamReplay`, `/ketchup`)?
   -> **Put it in `packages/relman`**. Prohibited in `packages/testagent`.
3. **Q3**: Is it a general statistical or stabilization algorithm (e.g., `Soft-HURT`, Regret pinning, offline replay)?
   -> If it evaluates **target software or benchmark artifacts**, it belongs in **`packages/testagent`**. If it governs **the review/release agent harness itself**, it belongs in **`packages/relman`**.

---

## 4. Phased Consolidation Roadmap

| Milestone | Scope | Exit Criteria |
|---|---|---|
| **M1 (Foundation — Completed)** | Monorepo merge preserving full histories, centralized `docs/research/`, `contracts/` schemas + fixtures, 3-profile `plugins/`, path-scoped CI, and structural boundary guard tests | `go test`, `check-doc-sync`, `check-english`, `pytest` offline, and boundary guards all pass |
| **M2 (Bridges — Completed)** | `testagent` emits `proof-receipt.v1` + exposes `testagent gateway ask`; `relman` adds `internal/validate/testagent_bridge.go`, Web UI Lab support, and optional `gateway-ask.v1` privacy delegation | Cross-language integration suite passes end-to-end; Gate-Only still passes without Python |
| **M3 (Consolidation — Completed)** | Profile-scoped `--profile suite` MCP surfaces (40 -> 21 disjoint tools: 9 Lab + 12 Gate), `proof-receipt.v1.telemetry` -> unified `relman` `SIMService` rollup, frozen standalone overlap markers, and Boundary Guard 6 | All 3 profiles remain backward-compatible; Boundary Guard 6 & SIM E2E tests pass |
