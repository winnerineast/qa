# Shared QA Contracts (`contracts/`)

This directory is the **Single Source of Truth (SSOT)** for zero-content JSON interchange between `packages/testagent` (Producer) and `packages/relman` (Consumer).

## Versioning & Compatibility Rules

1. **Mandatory `schema_version` Field**: Every contract payload MUST declare its exact `schema_version` string (`"proof-receipt.v1"`, `"gateway-ask.v1"`).
2. **Additive-Only Evolution Within a Major Version**: Within `v1`, only optional fields may be added. Existing required fields, enums, types, and semantics MUST NOT change incompatibly.
3. **Breaking Changes Require a New Major Version**: Incompatible changes MUST introduce `*.v2.schema.json` alongside `v1`.
4. **Fail-Closed Validation**: Consumers MUST reject unknown `schema_version` values, malformed hashes, or missing required fields explicitly—never silently coerce or downgrade.
5. **Zero-Content Invariant**: Contract payloads MUST carry only hashes, typed enums, counts, timings, and artifact references—never raw target source code, prompts, model responses, gold answers, or credentials.

## Schemas

| Contract | Producer -> Consumer | Purpose |
|---|---|---|
| [proof-receipt.v1.schema.json](proof-receipt.v1.schema.json) | `testagent` -> `relman` | Binds sandbox test, Playwright UI, `FR-DP` architecture, and benchmark evidence to `head_sha` + `patch_id` for deterministic release qualification |
| [gateway-ask.v1.schema.json](gateway-ask.v1.schema.json) | `relman` <-> `testagent` | Optional M2 delegation for `T2_ENTERPRISE` / `T3_PUBLIC` privacy-redacted LLM queries routed through `TestAgent`'s `TokenVault` & `EgressGuard` |
