# QA — Unified Software Testing & Release Governance Suite

**QA** unites **TestAgent (`packages/testagent`, Python 3.13 Sovereign Lab)** and **ReleaseManager (`packages/relman`, Go Static Control Plane)** in a single monorepo with strict architectural decoupling, zero-copy JSON contracts, and artifact-isolated delivery.

- **Producer of Empirical Proof (`packages/testagent`)**: Isolated read-only sandbox testing, Playwright UI Feature Maps, local multimodal UX inspection, polyglot Tree-sitter architecture entropy & Axiomatic `FR-DP` governance, statistical Benchmark Factory (`Soft-HURT`, `delta` noise band, `L2` cost, leakage screen), and a 4-tier privacy sovereignty gateway (`T0_LOCAL` -> `T3_PUBLIC`).
- **Consumer of Proof & Release Governor (`packages/relman`)**: Zero-CGO static Go binary (`1` direct dependency: `modernc.org/sqlite`) delivering 7-layer diff review, formal statechart/TLA+/Lean 4 verification, GitHub Enterprise & SHIP-HATS GitLab PR/MR stack gating (`Tier 0-4`, `CF_LEVEL 1-4`, SoD, `git patch-id`, `ProdPolicyLock`), global ANDON interlocks, air-gapped Web UI, `/ketchup` sign-offs, unified harness evolution (`SIM` / Poteto Pyramid / `Dream-RSI`), and SHA-256 CAB/IM8 audit bundles.

---

## Three Deployment Profiles

Different teams adopt **QA** according to their environment and compliance constraints without pulling unnecessary runtime dependencies:

| Profile | Runtime Footprint | Target Audience & Environment | Install / Entry Point |
|---|---|---|---|
| **Lab-Only (`testagent`)** | Python 3.13 + Playwright/Tree-sitter/Presidio | Developers, QA engineers, and AI/RAG teams running local or sandboxed testing, UI maps, `FR-DP` checks, and benchmarks without Forge/SGTS workflows | [packages/testagent](packages/testagent/README.md) (`uv tool install` / `.claude-plugin`) |
| **Gate-Only (`relman`)** | Single static Go binary (`CGO_ENABLED=0`, 0 Python) | Air-gapped SGTS / CStack / SHIP-HATS `CF_LEVEL 4` CI runners, release managers, and security/CAB reviewers enforcing PR gates and consuming offline proof receipts | [packages/relman](packages/relman/README.md) (`go build` / `relman ui`) |
| **Full-Suite (`qa-suite`)** | Both runtimes wired via [contracts/](contracts/README.md) | Developer workstations and integrated CI where `testagent` produces signed `proof-receipt.v1` receipts (plus `T2/T3` privacy proxying) for `relman`, exposing **21 disjoint MCP tools** (`9` Lab + `12` Gate via `--profile suite`, down from `40`) | [plugins/qa-suite](plugins/qa-suite/README.md) |

---

## Repository Layout

```text
QA/
├── AGENTS.md                 # Workspace-wide engineering & boundary rules
├── ARCHITECTURE.md           # Block-diagonal FR-DP matrix & 3-Question Routing Law
├── README.md                 # Suite overview & 3 deployment profiles
├── .claude-plugin/           # Unified 3-profile marketplace (qa-suite, relman, testagent)
├── contracts/                # Versioned JSON Schemas & golden fixtures (SSOT)
├── docs/research/            # Centralized research papers & ownership matrix
├── packages/
│   ├── relman/               # Go Control Plane (independent go.mod, zero CGO)
│   └── testagent/            # Python Sovereign Lab (independent pyproject.toml)
├── plugins/qa-suite/         # Unified Full-Suite Antigravity & Claude Code plugins
└── tests/integration/        # Cross-package contract & boundary guard tests
```

---

## Quickstart & Verification

### 1. Gate-Only (`packages/relman`, Go)
```powershell
cd packages/relman
$env:CGO_ENABLED = '0'
go run ./scripts/check-english -root ../..
go run ./scripts/check-doc-sync
go vet ./...
go test -count=1 ./...
go build -trimpath -ldflags="-s -w" -o bin/relman.exe ./cmd/relman
```

### 2. Lab-Only (`packages/testagent`, Python 3.13)
```powershell
cd packages/testagent
python -m pytest -q -m "not live and not ui"
```

### 3. Shared Contracts, Boundary Guards & Cross-Language E2E
```powershell
python -m pytest -q tests/integration/
```

---

## Milestones
- **M1 (Completed)**: Monorepo consolidation with preserved git histories, block-diagonal `FR-DP` constitution, versioned `proof-receipt.v1` & `gateway-ask.v1` schemas, unified 3-profile plugin surfaces, path-scoped CI, and boundary guard tests.
- **M2 (Completed)**: `testagent` signed `proof-receipt.v1` emitter (`--receipt-out`) + `gateway ask` local redaction proxy and `relman` verification bridge (`verify import-proof`, `validate --proof-receipt`, Web UI, `GatewayAskRunner`).
- **M3 (Completed)**: Profile-scoped MCP surfaces (`--profile suite` consolidating 40 -> 21 disjoint tools), unified `SIMService` rollup via `proof-receipt.v1.telemetry`, overlap freeze markers, and Boundary Guard 6.
