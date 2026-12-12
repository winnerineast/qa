# AGENTS.md — binding rules for every coding agent in TestAgent

## Environment
- Windows 11, PowerShell, Python 3.13 (`.venv\Scripts\python`).
- Git push only when explicitly requested by the user.
- One plan step = one commit, explicit paths, English commit messages (`feat(<area>): ...`).

## Code & Content Rules
- English only in all committed files, identifiers, comments, docs, and commit messages.
- Files MUST be UTF-8 without BOM (write via Python/file tools, never PowerShell `Set-Content`/`Out-File`).
- Occam: stdlib first; no speculative abstractions; no new dependencies beyond `requirements.txt` / `requirements-dev.txt`.
- No silent fallbacks: never `except Exception: pass`; unknown config keys raise; missing tools/filters produce explicit statuses (`tool_unavailable`, `skipped_by_policy`, `denied_no_filter`), never quiet downgrades.
- No shims: changed schema/key/signature makes the old form raise.

## Target Isolation & Security
- NEVER write to a target repository: no write git commands against the target, no files created there, never run commands with `cwd` inside the target repo. Read-only git (`rev-parse`, `log`, `show`, `cat-file`, `ls-files`, `clone` source-side only) is permitted.
- NEVER read or print target secrets (`*.key`, `*.token`, `ICA Key.txt`, `API KEY/`) or external KB/settings dirs (`%USERPROFILE%\.project-kg\`, `%LOCALAPPDATA%\project-kg\`).
- NEVER log prompt text, response text, or API keys. Receipts and egress ledger rows are zero-content (hashes, counts, latency only).
- Tests MUST resolve all state from `TESTAGENT_HOME` (default `%LOCALAPPDATA%\testagent`) and `TESTAGENT_MODELS`, overridden to `tmp_path` by `tests/conftest.py`.

## Verification & Hand-back
- Offline suite: `.venv\Scripts\python -m pytest -q -m "not live"` (must pass with Ollama stopped and no API keys).
- Revert proof required per behavioural guard: revert product code -> test fails -> restore -> test passes.
- Hand-back must include: commit hash; test count; revert proofs; files touched.
