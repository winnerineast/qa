"""Tests for line-break preservation, public-OSS span scope, invariant guards, and batched Presidio."""

from __future__ import annotations

from pathlib import Path

import pytest

from testagent.contracts import CommandsConfig, FilesConfig, TargetProfile, Tier
from testagent.privacy import DeniedFile, FilterPipeline, PermissionMatrix, Rehydrator, TokenVault
from testagent.privacy.filters import (
    FilterContext,
    PresidioFilter,
    SecretFilter,
    Span,
    build_js_project_symbols,
    build_python_project_symbols,
)


def test_standalone_cr_roundtrip_python_and_js(tmp_path: Path) -> None:
    js_src = 'const s = "a\rb";\n/* block\rline2 */\nfunction fnDemo(argVal) { return s + argVal; }\n'
    py_src = 'def py_demo():\n    x = """part1\rpart2"""\n    return x\n'
    prof = TargetProfile(
        name="demo",
        repo=str(tmp_path),
        commands=CommandsConfig(full_suite=["pytest"], targeted=["pytest"]),
    )
    syms = build_python_project_symbols({"a.py": py_src}) | build_js_project_symbols({"b.js": js_src})
    with TokenVault("demo", db_path=tmp_path / "v.db", salt=b"e" * 32) as vault:
        pipe = FilterPipeline(matrix=PermissionMatrix.load(), vault=vault, profile=prof, project_symbols=syms, wordlist_terms=[])
        reh = Rehydrator(vault)

        p_js = pipe.prepare_file("b.js", js_src, Tier.T3_PUBLIC)
        assert not isinstance(p_js, DeniedFile)
        assert len(p_js.text.splitlines(keepends=True)) == len(js_src.splitlines(keepends=True))
        assert reh.text(p_js.text).text == js_src

        p_py = pipe.prepare_file("a.py", py_src, Tier.T3_PUBLIC)
        assert not isinstance(p_py, DeniedFile)
        assert len(p_py.text.splitlines(keepends=True)) == len(py_src.splitlines(keepends=True))
        assert reh.text(p_py.text).text == py_src


def test_atomic_span_across_lines_preserves_line_count_and_roundtrips(tmp_path: Path) -> None:
    class MultilinePiiFilter:
        name = "fake_multiline_pii"
        categories = ("pii", "infra_identifier", "business_term")
        languages = ("*",)

        def detect(self, text: str, lang: str, ctx: FilterContext) -> list[Span]:
            idx = text.find("Jane\nDoe")
            if idx == -1:
                return []
            return [Span(idx, idx + len("Jane\nDoe"), "pii", "PERSON")]

    txt = "Author:\nJane\nDoe\nToken: sk-TESTCANARY0123456789abcdef\n"
    prof = TargetProfile(
        name="demo",
        repo=str(tmp_path),
        commands=CommandsConfig(full_suite=["pytest"], targeted=["pytest"]),
    )
    with TokenVault("demo", db_path=tmp_path / "v.db", salt=b"f" * 32) as vault:
        pipe = FilterPipeline(
            matrix=PermissionMatrix.load(),
            vault=vault,
            profile=prof,
            filters=[SecretFilter(), MultilinePiiFilter()],
            wordlist_terms=[],
        )
        prep = pipe.prepare_file("notes.md", txt, Tier.T2_ENTERPRISE)
        assert not isinstance(prep, DeniedFile)
        assert len(prep.text.splitlines(keepends=True)) == len(txt.splitlines(keepends=True))
        assert "Jane" not in prep.text
        assert "Doe" not in prep.text
        assert "sk-TESTCANARY0123456789abcdef" not in prep.text
        assert Rehydrator(vault).text(prep.text).text == txt


def test_public_oss_skips_ast_and_path_but_masks_secrets(tmp_path: Path) -> None:
    js_src = '// Vendor comment\nfunction vendorHelper(argOne) { return "sk-TESTCANARY0123456789abcdef"; }\n'
    prof = TargetProfile(
        name="demo",
        repo=str(tmp_path),
        commands=CommandsConfig(full_suite=["pytest"], targeted=["pytest"]),
        files=FilesConfig(public_oss=["vendor/**"]),
    )
    syms = build_js_project_symbols({"vendor/lib.js": js_src})
    with TokenVault("demo", db_path=tmp_path / "v.db", salt=b"p" * 32) as vault:
        pipe = FilterPipeline(matrix=PermissionMatrix.load(), vault=vault, profile=prof, project_symbols=syms, wordlist_terms=[])
        prep = pipe.prepare_file("vendor/lib.js", js_src, Tier.T3_PUBLIC)
        assert not isinstance(prep, DeniedFile)
        assert prep.redacted_relpath == "vendor/lib.js"
        assert "vendorHelper" in prep.text
        assert "// Vendor comment" in prep.text
        assert "sk-TESTCANARY0123456789abcdef" not in prep.text


def test_invariant_violation_returns_denied_file_instead_of_crashing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    py_src = "def alpha_fn():\n    return 1\n"
    prof = TargetProfile(
        name="demo",
        repo=str(tmp_path),
        commands=CommandsConfig(full_suite=["pytest"], targeted=["pytest"]),
    )
    syms = build_python_project_symbols({"a.py": py_src})
    with TokenVault("demo", db_path=tmp_path / "v.db", salt=b"i" * 32) as vault:
        pipe = FilterPipeline(matrix=PermissionMatrix.load(), vault=vault, profile=prof, project_symbols=syms, wordlist_terms=[])
        monkeypatch.setattr(pipe, "_replacement_for_span", lambda *a, **kw: "X\nY")
        res = pipe.prepare_file("a.py", py_src, Tier.T3_PUBLIC)
        assert isinstance(res, DeniedFile)
        assert res.reason == "internal_invariant_violation"


def test_batched_presidio_maps_exact_offsets_across_multiple_comments() -> None:
    src = (
        "# Contact Jordan Example at jordan.example@example.org\n"
        "def f1():\n"
        "    return 1\n"
        "# Plain comment without entities\n"
        "def f2():\n"
        "    # Second note mentioning Jordan Example in context\n"
        "    return 2\n"
    )
    from testagent.privacy.filters.py_ast import PyAstFilter

    ast_spans = PyAstFilter().detect(src, "python", FilterContext())
    assert ast_spans is not None
    regions = [(s.start, s.end) for s in ast_spans if s.category == "comment_doc_literal"]
    spans = PresidioFilter().detect(
        src,
        "python",
        FilterContext(presidio_model="en_core_web_lg", text_regions=regions),
    )
    person_texts = [(s.start, s.end, src[s.start : s.end]) for s in spans if s.kind == "PERSON"]
    jordan_hits = [item for item in person_texts if item[2] == "Jordan Example"]
    assert len(jordan_hits) == 2
    assert jordan_hits[0][0] != jordan_hits[1][0]
