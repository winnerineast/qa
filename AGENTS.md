# AGENTS.md — Binding Rules for All Coding Agents in `QA`

All AI coding agents operating inside `C:\dev\QA` MUST follow these rules at all times:

## 1. Architectural Boundaries & Routing
- Follow [ARCHITECTURE.md](ARCHITECTURE.md) strictly: obey the block-diagonal `FR-DP` matrix and the **3-Question Routing Law** before creating or modifying any capability.
- **Keep `packages/testagent` independent (`Lab-Only`)**: Never import, shell out to, or hardcode `relman` inside `packages/testagent/testagent/`.
- **Keep `packages/relman` standalone & zero-CGO (`Gate-Only`)**: Never introduce CGO, Python runtime dependencies, or direct imports of `packages/testagent` inside `packages/relman/`. Cross-package integration goes strictly through [contracts/](contracts/README.md).
- **No duplicate research PDFs**: Store papers exclusively in [docs/research/](docs/research/REFERENCES.md) and update its ownership table before introducing paper-derived designs.

## 2. Repository Artifacts: English-Only & UTF-8 Without BOM
- All source code, identifiers, comments, docstrings, Markdown documentation, JSON schemas/fixtures, workflow files, and git commit messages MUST be strictly English-only (zero CJK runes anywhere in tracked files).
- Write files using UTF-8 without BOM. On Windows PowerShell, do NOT use `Set-Content` or `Out-File` to write source/JSON/Markdown files.
- Direct chat responses to the human user may match the user's preferred language.

## 3. Package-Local Rules
- When editing inside `packages/relman/`, also obey [packages/relman/AGENT.md](packages/relman/AGENT.md) and keep `scripts/check-doc-sync` and `packages/relman/testagent.arch.toml` passing.
- When editing inside `packages/testagent/`, also obey [packages/testagent/AGENTS.md](packages/testagent/AGENTS.md) (zero-write target isolation, fail-closed status enums, zero-content ledgers, `testagent.arch.toml` `FR-DP` compliance).

## 4. Required Verification Before Hand-Back
- **English-only check (entire repo)**: `go run ./scripts/check-english -root ../..` (from `packages/relman`)
- **Relman checks**: `CGO_ENABLED=0` `go vet ./...`, `go test -count=1 ./...`, and `go run ./scripts/check-doc-sync` (from `packages/relman`)
- **TestAgent offline suite**: `python -m pytest -q -m "not live and not ui"` (from `packages/testagent`)
- **Contract & boundary guards**: `python -m pytest -q tests/integration/test_contracts_and_boundaries.py` (from repo root)
