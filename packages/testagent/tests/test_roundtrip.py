"""Tests for byte-for-byte comment/string round-trip and container-level Presidio skip."""

from __future__ import annotations

from pathlib import Path

from testagent.contracts import CommandsConfig, TargetProfile, Tier
from testagent.privacy.filters import build_js_project_symbols, build_python_project_symbols
from testagent.privacy.matrix import PermissionMatrix
from testagent.privacy.pipeline import DeniedFile, FilterPipeline
from testagent.privacy.rehydrate import Rehydrator
from testagent.privacy.vault import TokenVault


def test_exact_roundtrip_python_crlf_and_js_and_presidio_skip(tmp_path: Path) -> None:
    py_src = (
        "#nospace comment\r\n"
        "# spaced comment Jordan Example\r\n"
        "def compute_item(item_val):\r\n"
        '    """First line\r\n'
        "    \r\n"
        '    Third line"""\r\n'
        "    s1 = 'single quoted'\r\n"
        '    s2 = f"val={item_val}"\r\n'
        "    return s1 + s2\r\n"
    )
    js_src = (
        "//nospace\n"
        "/* multi\n"
        "   \n"
        " line */\n"
        "function makeLabel(labelVal) {\n"
        "  return `hi ${labelVal}`;\n"
        "}\n"
    )
    prof = TargetProfile(
        name="demo",
        repo=str(tmp_path),
        commands=CommandsConfig(full_suite=["pytest"], targeted=["pytest"]),
    )
    syms = build_python_project_symbols({"a.py": py_src}) | build_js_project_symbols({"b.js": js_src})
    matrix = PermissionMatrix.load()
    with TokenVault("demo", db_path=tmp_path / "v.db", salt=b"r" * 32) as vault:
        pipe = FilterPipeline(matrix=matrix, vault=vault, profile=prof, project_symbols=syms, wordlist_terms=[])
        reh = Rehydrator(vault)

        for tier in (Tier.T2_ENTERPRISE, Tier.T3_PUBLIC):
            p_py = pipe.prepare_file("a.py", py_src, tier)
            assert not isinstance(p_py, DeniedFile)
            assert reh.text(p_py.text).text == py_src
            if tier == Tier.T3_PUBLIC:
                assert "presidio" in p_py.skipped_filters
                assert "compute_item" in p_py.replaced_originals.get("code_identifier", set())
            else:
                assert "presidio" not in p_py.skipped_filters

            p_js = pipe.prepare_file("b.js", js_src, tier)
            assert not isinstance(p_js, DeniedFile)
            assert reh.text(p_js.text).text == js_src
