# TestAgent

**TestAgent** (`v1.4`) is a standalone Python 3.13 proactive testing, UI/UX verification, benchmark evaluation, and architecture-entropy governance agent. It evaluates software repositories cleanly inside isolated throwaway sandboxes using orthogonal Step-1 project intake triage (`testagent plan`), deterministic probes (with Streamlit/Gradio & nested Python UI auto-detection), polyglot Tree-sitter analysis, protocol-driven `SARIF 2.1.0` / `JUnit XML` parsing, Playwright Feature Maps, multi-model code review, closed-loop `L0`-annealed patch verification, enforceable layered + Axiomatic `FR–DP` lower-triangular architecture governance (`testagent.arch.toml`), a zero-content data-driven Benchmark Factory (`testagent bench` with `Soft-HURT` / `δ` noise / `L2` cost / leakage gates), zero-content dead-end/invariant/causal ledgers (`schema v5`), Directional Regret (`[P2]`/`[P1]`) `Human Comprehension Brief`s, on-demand adversarial comparison, offline replay-gated `Process Advisor` (`advisor replay`), CI/CD gates, and dual Antigravity / Claude Code plugins — routing every model call through a **4-tier sovereignty ladder** governed by a fail-closed permission matrix.

See [DESIGN.md](DESIGN.md) for the complete architectural specification (`v1.2`–`v1.4`).

## Install & Use in Antigravity / Claude Code (`v1.4`)

```powershell
# 1. Install isolated global CLI (reuses existing Git credentials for internal repos)
uv tool install "git+https://github.ibm.com/ling-li2/TestAgent.git"
# Or with Playwright UI support:
# uv tool install "testagent[ui] @ git+https://github.ibm.com/ling-li2/TestAgent.git"

# 2. Download local spaCy model (add --with-ui for Playwright Chromium)
testagent setup --with-ui

# 3. Register TestAgent skill, rules, and MCP server in Antigravity and Claude Code
testagent install-plugin --agent all
```

Or install directly as a Claude Code plugin from this repository:

```powershell
/plugin install testagent --marketplace ling-li2/QA
# Or register the marketplace via CLI:
claude plugin marketplace add https://github.ibm.com/ling-li2/QA.git
claude plugin install testagent
```

### Exposed MCP Tools (17 Tools + 2 Built-in Prompts)

Once registered via `testagent install-plugin` or started via `testagent mcp`, agents have direct access to 17 target-isolated MCP tools and 2 orchestration prompts (`prompts/list`):

| Tool | Purpose |
|---|---|
| `testagent_plan_check` | Step-1 Project Intake Triage (`0` LLM tokens): classify repository along `rigor × traits`, render Triage Card, and persist under `TESTAGENT_HOME` |
| `testagent_comprehension_brief` | Render a bounded 1-page zero-content `Human Comprehension Brief` (`[P2]`/`[P1]` Directional Regret queue, `FR–DP` deltas, invariants, bench compare, dead-end hits, causal drift) |
| `testagent_process_advisor` | Run read-only cross-run `Process Advisor` (`analyze`, zero-LLM historical `replay`, or `list`) over zero-content `FindingsStore` telemetry |
| `testagent_full_audit` | One-click full-suite audit (`check(focus="all")` + latest run, findings, `ArchMap` + Mermaid + `FR–DP` matrix, `RefactorTask` pool, and starter `testagent.arch.toml` draft if missing) |
| `testagent_check` | Run one-click zero-config repository check (`quick` / `standard` / `deep`, `code` / `ui` / `arch` / `all`) |
| `testagent_arch_init_rules` | Infer starter layered + Axiomatic `FR–DP` lower-triangular `testagent.arch.toml` rules read-only |
| `testagent_list_findings` | Query findings filtered by target, run, severity, probe, or lifecycle state |
| `testagent_get_finding` | Inspect full evidence, reproduction steps, and fix context for a finding fingerprint |
| `testagent_latest_run` | Retrieve summary metrics and probe outcomes for the latest run |
| `testagent_verify_fix` | Re-run verification in an isolated sandbox after applying a fix |
| `testagent_set_lifecycle` | Update finding lifecycle status (e.g., `fixed`, `wont_fix`, `suppressed`) |
| `testagent_arch_map` | Build or inspect the repository `ArchMap`, optional Mermaid graph, and `FR–DP` matrix (`fr_matrix=true`) |
| `testagent_arch_plan` | Generate prioritized `RefactorTask` items (callers, baseline tests, options, deletion checklists) |
| `testagent_verify_refactor` | Independently verify deleted legacy modules, zero residual callers, entropy budget delta, `fr_ok`, and suite health |
| `testagent_bench_validate` | Parse a target `bench/*.bench.toml` spec read-only and run preflight gates (`dataset_hash`, `gold_coverage`, `scorer_selftest`) |
| `testagent_bench_run` | Execute an A/B or grounded QA benchmark (`retrieval.recall_at_k@1`, `classification.accuracy@1`, `qa.grounded@1`) read-only and return sanitized scorecard JSON + Markdown |
| `testagent_bench_compare` | Compare two saved benchmark result JSONs (Directional Regret `regret_queue`, optional `Soft-HURT` / `strict_non_regression` / `L2` cost / noise gates, `--target` memory bridge) |

Built-in MCP prompts (`prompts/list` / `prompts/get`): `testagent_full_suite_with_fr` and `testagent_refactor_closed_loop`.

## Tier Ladder (Sovereignty Ladder)

- **T0_LOCAL**: deterministic tools (`ruff`, `pytest`, `git`, Playwright/Chromium, SARIF/JUnit runners) and local Ollama (`http://localhost:11434`, including local multimodal vision via `ui_vision`).
- **T1_TRUSTED_HOST**: owner-owned HTTPS GPU/model hosts pinned by build digest (`ui_vision` is strictly capped at `<= T1_TRUSTED_HOST`).
- **T2_ENTERPRISE**: enterprise OpenAI-compatible gateways and `claude` CLI; PII, infra identifiers, and business terms filtered before egress (`ui_screenshot` is blocked at `T2`/`T3`).
- **T3_PUBLIC**: public frontier CLIs (`codex`, `agy`) and GitHub Models; runs only on sanitized workspaces with identifiers, comments/strings, paths, PII, infra, business terms, and secrets pseudonymized locally via `vault.db`.

## Quickstart (One-Click Zero-Config Check)

Using the globally installed `testagent` CLI (or `.venv\Scripts\python -m testagent.cli` from a source checkout):

```powershell
# Fast diff-scoped code + UI check (auto-initializes profile outside the target repo)
testagent check C:\dev\my_app --mode quick

# Full offline verification (tests + lint + guardrails + UI/Feature Map)
testagent check C:\dev\my_app --mode standard --fail-on high

# Deep AI + visual UX inspection using local Ollama (falls back safely if Ollama is stopped)
testagent check C:\dev\my_app --mode deep

# Architecture entropy, cycles, duplication, temporal coupling, and SSOT check alone
# (Automatically denoises vendor/minified JS bundles and recognizes HTML <script src> entrypoints)
testagent check C:\dev\my_app --focus arch --mode standard
```

## Architecture Governance & Multi-Agent Refactor Verification

TestAgent validates both target repositories and itself (`testagent.arch.toml`: 7-layer DAG, `FR1`–`FR7` lower-triangular design matrix, `max_cycles = 0`, `entropy_budget_delta = 0`):

```powershell
# Inspect persisted ArchMap + Mermaid dependency graph + FR-DP lower-triangular design matrix
testagent arch map --target my_app --mermaid --fr-matrix

# Generate starter dual-mode architecture rules (add --with-fr for Axiomatic FR-DP matrix rules)
testagent arch init-rules --target my_app --with-fr

# Inspect prioritized RefactorTask pool (callers, baseline tests, options, deletion checklists)
testagent arch plan --target my_app

# Refactor verification
testagent arch verify-refactor --target my_app --expect-deleted pkg/old_shim.py
```

## Agent & RAG Benchmark Factory (`qa.grounded@1`, Telemetry & A/B Compare)

```powershell
# Validate pinned dataset hashes, gold coverage, and scorer selftest gates
testagent bench validate --repo C:\dev\my_app --spec bench/qa.bench.toml

# Run all arms or one arm read-only and save sanitized scorecard outside the target repo
testagent bench run --repo C:\dev\my_app --arm baseline --out C:\tmp\baseline.json
testagent bench run --repo C:\dev\my_app --arm candidate --out C:\tmp\candidate.json

# Paired bootstrap CI, McNemar test, group breakdown, telemetry deltas, promotion gate, and target memory bridge
testagent bench compare C:\tmp\baseline.json C:\tmp\candidate.json --gate-mode soft_hurt --target my_app --out C:\tmp\diff.json
```

## Power-User CLI Commands

```powershell
# Health check (matrix, Presidio/spaCy, all 6 Tree-sitter grammars, Playwright/Chrome, keyring, models)
testagent doctor
testagent init --target my_app --repo C:\dev\my_app

# Deterministic probes, SARIF 2.1.0 / HTML reports, and baseline-aware CI gate
testagent run --target my_app --probes test_suite,static_lint,guardrails,ui_smoke --sarif report.sarif --fail-on high
testagent run --target my_app --probes static_lint,ui_smoke --diff-only
testagent verify-claims --target my_app

# Tier-bounded multi-model review, UI user simulation, local vision audit, and L0-annealed closed-loop fix (escalated_budget_exhausted on sprawl)
testagent review --target my_app --min-tier T0_LOCAL --max-tier T3_PUBLIC --probes static_lint,llm_review,test_gap,ui_user_sim,ui_vision
testagent fix --target my_app --fingerprint <fp> --min-tier T0_LOCAL --max-tier T2_ENTERPRISE --max-attempts 3

# Human Comprehension Brief, offline Process Advisor replay, UI Feature Map, and CI templates
testagent brief --target my_app --write
testagent advisor replay --target my_app --json
testagent advisor approve --target my_app --id <rule_id>  # add --force-override --override-reason "..." to bypass failed replay
testagent ui map --target my_app --mermaid
testagent ui approve-baseline --target my_app --route /
testagent triage --target my_app --fingerprint <fp> --lifecycle wont_fix --reason "accepted risk"
testagent ci init --provider github --target my_app

# Stdio MCP server, budget telemetry, setup/plugin management, and sandbox GC
testagent mcp
testagent budget report --target my_app --last 10 --suggest
testagent gc
```

## Development / Source Checkout Setup

```powershell
py -3.13 -m venv .venv --system-site-packages
.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
pip install --no-build-isolation --no-deps -e .
python -m spacy download en_core_web_lg

# Optional UI/UX browser & Feature Map automation (requires local Chrome/Edge or Playwright Chromium)
pip install -r requirements-ui.txt
python -m playwright install chromium
```

## Layered Test Execution

```powershell
# 1. Ultra-fast unit suite (skips live, browser UI, and heavy Presidio/sandbox suites)
.venv\Scripts\python -m pytest -q -m "not live and not ui and not slow"

# 2. Full non-UI offline suite
.venv\Scripts\python -m pytest -q -m "not live and not ui"

# 3. Full offline acceptance suite (256 tests; must pass with Ollama stopped and no API keys)
.venv\Scripts\python -m pytest -q -m "not live"

# Optional parallel speedup for non-UI suites (requires pytest-xdist; keep ui tests sequential on Windows)
.venv\Scripts\python -m pytest -q -n 4 -m "not live and not ui"
```
