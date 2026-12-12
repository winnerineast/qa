"""Offline tests for M3 LanguageSpec registry, Go/TS/Rust Tree-sitter filtering, and universal header excerpts."""

from __future__ import annotations

from pathlib import Path

import pytest

from testagent.contracts import CommandsConfig, ModelTask, TargetProfile, Tier
from testagent.languages import LanguageSpec, extract_header_excerpt, get_language_spec
from testagent.privacy import EgressAuditor, EgressGuard, FilterPipeline, PermissionMatrix, Rehydrator, TokenVault
from testagent.privacy.filters import FilterContext, TreeSitterLanguageFilter, build_treesitter_project_symbols
from testagent.privacy.pipeline import DeniedFile


def test_go_and_typescript_redaction_rehydration_and_header_excerpt(tmp_path: Path) -> None:
    go_body = "\n".join(f"    v{i} := secretWorker(arg)" for i in range(1, 55))
    go_src = (
        "package review\n"
        'import "fmt"\n'
        "const MaxGateRetries = 3\n"
        "type ReviewGate struct { EndpointName string }\n"
        "// secret comment about Acme\n"
        "func secretWorker(arg string) string {\n"
        f"{go_body}\n"
        '    return fmt.Sprint(arg, "secret literal")\n'
        "}\n"
    )
    ts_src = (
        'import { Config } from "./cfg";\n'
        "interface GateResult { ok: boolean }\n"
        "// internal note\n"
        "export function checkPolicy(cfg: GateResult): boolean {\n"
        "    return cfg.ok;\n"
        "}\n"
    )

    syms = build_treesitter_project_symbols([("go", go_src), ("typescript", ts_src)])
    assert "secretWorker" in syms
    assert "MaxGateRetries" in syms
    assert "checkPolicy" in syms
    assert "fmt" not in syms

    prof = TargetProfile(
        name="poly_m3",
        repo=str(tmp_path),
        commands=CommandsConfig(full_suite=["go", "test"], targeted=["go", "test"]),
    )
    matrix = PermissionMatrix.load()
    with TokenVault("poly_m3", db_path=tmp_path / "vm3.db", salt=b"g" * 32) as vault:
        pipe = FilterPipeline(matrix=matrix, vault=vault, profile=prof, project_symbols=syms)
        prep_go = pipe.prepare_file("internal/gate.go", go_src, Tier.T3_PUBLIC)
        assert not isinstance(prep_go, DeniedFile)
        assert prep_go.language == "go"
        assert "secretWorker" not in prep_go.text
        assert "MaxGateRetries" not in prep_go.text
        assert "secret literal" not in prep_go.text
        assert "fmt.Sprint" in prep_go.text
        assert Rehydrator(vault).text(prep_go.text).text == go_src

        prep_ts = pipe.prepare_file("web/policy.ts", ts_src, Tier.T3_PUBLIC)
        assert not isinstance(prep_ts, DeniedFile)
        assert prep_ts.language == "typescript"
        assert "checkPolicy" not in prep_ts.text
        assert Rehydrator(vault).text(prep_ts.text).text == ts_src

        # Universal Tree-sitter header excerpt for Go works under T3 EgressGuard without AuditBlocked.
        auditor = EgressAuditor(matrix=matrix, presidio_model=prof.presidio_model)
        guard = EgressGuard(pipeline=pipe, auditor=auditor, file_reader=lambda _p: go_src)
        ep = type("Ep", (), {"id": "codex-cli", "tier": Tier.T3_PUBLIC})()
        prepared = guard.prepare(
            ModelTask(
                role="review",
                prompt="Inspect focus line",
                payload_files=["internal/gate.go"],
                max_file_chars=1200,
                focus_lines={"internal/gate.go": 52},
            ),
            ep,  # type: ignore[arg-type]
        )
        tok_const = vault.get_or_create("code_identifier", "MaxGateRetries")
        assert tok_const in prepared.task.prompt
        assert "// [L1..L" in prepared.task.prompt

        hdr_ts = extract_header_excerpt(prep_ts.text, "typescript", before_line=5, max_chars=500)
        assert "// [L1..L" in hdr_ts


def test_missing_treesitter_grammar_fails_closed_at_t3(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rs_src = "fn compute_hash(x: i32) -> i32 { x + 1 }\n"
    spec = get_language_spec("rust")
    assert spec is not None
    monkeypatch.setattr(LanguageSpec, "load_language", lambda self: None)

    assert TreeSitterLanguageFilter().detect(rs_src, "rust", FilterContext()) is None
    prof = TargetProfile(
        name="fail_m3",
        repo=str(tmp_path),
        commands=CommandsConfig(full_suite=["cargo", "test"], targeted=["cargo", "test"]),
    )
    with TokenVault("fail_m3", db_path=tmp_path / "vf.db", salt=b"f" * 32) as vault:
        pipe = FilterPipeline(matrix=PermissionMatrix.load(), vault=vault, profile=prof)
        res = pipe.prepare_file("src/lib.rs", rs_src, Tier.T3_PUBLIC)
        assert isinstance(res, DeniedFile)
        assert res.reason == "denied_no_filter"
