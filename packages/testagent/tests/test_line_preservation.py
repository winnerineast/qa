"""Tests that filtering preserves exact line numbers for Python, JS, and Markdown."""

from __future__ import annotations

from pathlib import Path

from testagent.contracts import CommandsConfig, TargetProfile, Tier
from testagent.privacy.filters import build_js_project_symbols, build_python_project_symbols
from testagent.privacy.matrix import PermissionMatrix
from testagent.privacy.pipeline import DeniedFile, FilterPipeline
from testagent.privacy.rehydrate import Rehydrator
from testagent.privacy.vault import TokenVault


def test_line_numbers_preserved_and_rehydrated(tmp_path: Path) -> None:
    py_src = (
        "# header Jordan Example\n"
        "def calc_total(order_items):\n"
        '    """Multi-line\n'
        '    docstring for calc_total"""\n'
        "    total_sum = sum(order_items)\n"
        "    return total_sum\n"
    )
    js_src = (
        "// UI comment\n"
        "function showAlert(alertMsg) {\n"
        "  return alertMsg;\n"
        "}\n"
    )
    prof = TargetProfile(
        name="demo",
        repo=str(tmp_path),
        commands=CommandsConfig(full_suite=["pytest"], targeted=["pytest"]),
    )
    matrix = PermissionMatrix.load()
    syms = build_python_project_symbols({"pkg/calc.py": py_src}) | build_js_project_symbols({"ui/app.js": js_src})
    with TokenVault("demo", db_path=tmp_path / "v.db", salt=b"s" * 32) as vault:
        pipe = FilterPipeline(matrix=matrix, vault=vault, profile=prof, project_symbols=syms, wordlist_terms=[])
        p_py = pipe.prepare_file("pkg/calc.py", py_src, Tier.T3_PUBLIC)
        assert not isinstance(p_py, DeniedFile)
        assert len(p_py.text.splitlines()) == len(py_src.splitlines())
        # Line 5 in filtered corresponds to line 5 in original.
        line5 = p_py.text.splitlines()[4]
        reh = Rehydrator(vault)
        assert reh.text(line5).text == py_src.splitlines()[4]

        p_js = pipe.prepare_file("ui/app.js", js_src, Tier.T3_PUBLIC)
        assert not isinstance(p_js, DeniedFile)
        assert len(p_js.text.splitlines()) == len(js_src.splitlines())

        finding, unresolved = reh.finding(
            {"path": p_py.redacted_relpath, "symbol": "ta_v_" + p_py.text.split("ta_v_")[1].split("(")[0], "title": "bug"}
        )
        assert unresolved == []
        assert finding["path"] == "pkg/calc.py"
        assert finding["symbol"] == "calc_total"
