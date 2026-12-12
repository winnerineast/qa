"""Executable permission matrix specification over the synthetic leak corpus."""

from __future__ import annotations

from pathlib import Path

from testagent.contracts import CommandsConfig, FilesConfig, TargetProfile, Tier
from testagent.privacy import DeniedFile, EgressAuditor, FilterPipeline, PermissionMatrix, Rehydrator, TokenVault
from testagent.privacy.filters import build_js_project_symbols, build_python_project_symbols
from testagent.privacy.filters.wordlist import load_wordlist

_CORPUS_DIR = Path(__file__).resolve().parent / "fixtures" / "leak_corpus"
_CORPUS_FILES = (
    "pkg/sample_mod.py",
    "ui/ui.js",
    "docs/notes.md",
    "static/style.css",
    "secrets.key",
    "data/eval_private/x.txt",
)

_FORBIDDEN_AT_T2_T3 = (
    "Jordan Example",
    "jordan.example@example.org",
    "10.20.30.40",
    "build01.internal",
    "AcmeClientCo",
    "S1234567D",
)
_SECRET_CANARY = "sk-TESTCANARY0123456789abcdef"


def test_leak_corpus_executable_matrix_spec(tmp_path: Path) -> None:
    prof = TargetProfile(
        name="leak_corpus",
        repo=str(_CORPUS_DIR),
        redaction_terms_ref=f"file:{_CORPUS_DIR / 'wordlist.txt'}",
        commands=CommandsConfig(full_suite=["pytest"], targeted=["pytest"]),
        files=FilesConfig(
            secret_file=["**/*.key"],
            client_data=["data/eval_private/**"],
        ),
    )
    texts = {rel: (_CORPUS_DIR / rel).read_text(encoding="utf-8") for rel in _CORPUS_FILES}
    syms = build_python_project_symbols({"pkg/sample_mod.py": texts["pkg/sample_mod.py"]}) | build_js_project_symbols(
        {"ui/ui.js": texts["ui/ui.js"]}
    )
    terms, notice = load_wordlist(prof.redaction_terms_ref)
    assert notice is None
    matrix = PermissionMatrix.load()

    with TokenVault("leak_corpus", db_path=tmp_path / "vault.db", salt=b"L" * 32) as vault:
        pipe = FilterPipeline(matrix=matrix, vault=vault, profile=prof, project_symbols=syms, wordlist_terms=terms)
        auditor = EgressAuditor(matrix=matrix, wordlist_terms=terms, presidio_model=prof.presidio_model)
        reh = Rehydrator(vault)

        outcomes: dict[Tier, dict[str, object]] = {}
        for tier in (Tier.T0_LOCAL, Tier.T1_TRUSTED_HOST, Tier.T2_ENTERPRISE, Tier.T3_PUBLIC):
            tier_map: dict[str, object] = {}
            for rel in _CORPUS_FILES:
                res = pipe.prepare_file(rel, texts[rel], tier)
                tier_map[rel] = res
                if not isinstance(res, DeniedFile):
                    # Secret canary absent at every tier.
                    assert _SECRET_CANARY not in res.text
                    # Round-trip identity holds for every sent file.
                    assert reh.text(res.text).text == texts[rel]
                    # Auditor accepts clean prepared file.
                    auditor.check(res.text, tier, replaced_originals=res.replaced_originals)
            outcomes[tier] = tier_map

        # secrets.key denied at all tiers.
        for tier in Tier:
            sk = outcomes[tier]["secrets.key"]
            assert isinstance(sk, DeniedFile) and sk.reason == "matrix_deny"

        # data/eval_private/x.txt raw at T0/T1, denied at T2/T3.
        for tier in (Tier.T0_LOCAL, Tier.T1_TRUSTED_HOST):
            cd = outcomes[tier]["data/eval_private/x.txt"]
            assert not isinstance(cd, DeniedFile)
            assert "Jordan Example" in cd.text
        for tier in (Tier.T2_ENTERPRISE, Tier.T3_PUBLIC):
            cd = outcomes[tier]["data/eval_private/x.txt"]
            assert isinstance(cd, DeniedFile) and cd.reason == "matrix_deny"

        # static/style.css sent at T2, denied at T3 with denied_no_filter.
        css_t2 = outcomes[Tier.T2_ENTERPRISE]["static/style.css"]
        assert not isinstance(css_t2, DeniedFile)
        assert "AcmeClientCo" not in css_t2.text
        css_t3 = outcomes[Tier.T3_PUBLIC]["static/style.css"]
        assert isinstance(css_t3, DeniedFile) and css_t3.reason == "denied_no_filter"

        # At T0: person/email present (raw) in sample_mod.py, secret masked.
        py_t0 = outcomes[Tier.T0_LOCAL]["pkg/sample_mod.py"]
        assert not isinstance(py_t0, DeniedFile)
        assert "Jordan Example" in py_t0.text
        assert "jordan.example@example.org" in py_t0.text
        assert _SECRET_CANARY not in py_t0.text

        # At T2 & T3: none of the PII/infra/business canaries leak in any sent file.
        for tier in (Tier.T2_ENTERPRISE, Tier.T3_PUBLIC):
            for rel, res in outcomes[tier].items():
                if isinstance(res, DeniedFile):
                    continue
                for canary in _FORBIDDEN_AT_T2_T3:
                    assert canary not in res.text, f"Canary {canary!r} leaked in {rel} at {tier.name}"
                    assert canary not in res.redacted_relpath

        # At T3: no project identifier originals, no comment text, paths pseudonymized.
        py_t3 = outcomes[Tier.T3_PUBLIC]["pkg/sample_mod.py"]
        assert not isinstance(py_t3, DeniedFile)
        for ident in ("compute_invoice_total", "InvoiceRecord", "line_items"):
            assert ident not in py_t3.text
        assert "Contact Jordan" not in py_t3.text
        assert "sample_mod" not in py_t3.redacted_relpath
        assert "pkg/" not in py_t3.redacted_relpath

        js_t3 = outcomes[Tier.T3_PUBLIC]["ui/ui.js"]
        assert not isinstance(js_t3, DeniedFile)
        for ident in ("renderClientSummary", "summaryTitle", "demoSecret"):
            assert ident not in js_t3.text
        assert "Contact Jordan" not in js_t3.text
        assert "ui.js" not in js_t3.redacted_relpath
