"""Unit tests for all privacy span detectors and skeletonization."""

from __future__ import annotations

from testagent.privacy.filters import (
    FilterContext,
    JsTreeSitterFilter,
    PresidioFilter,
    PyAstFilter,
    SecretFilter,
    WordlistFilter,
    build_js_project_symbols,
    build_python_project_symbols,
    is_valid_sg_nric_fin,
    make_python_skeleton,
)


def test_secret_filter_catches_secrets_and_spares_architectural_ids() -> None:
    text = (
        'key = "sk-TESTCANARY0123456789abcdef"\n'
        'aws = "AKIAIOSFODNN7EXAMPLE"\n'
        'uri = "https://admin:s3cr3tp4ss@db.example.org/app"\n'
        'ident = "my_long_architectural_component_identifier_v2"\n'
        'digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"\n'
        'wired = dict(api_key=chat_key, token=self.get_api_key("chat"))\n'
        'pw_lit = "password=RealP4ssword!"\n'
    )
    spans = SecretFilter().detect(text, "python", FilterContext())
    found = [text[s.start : s.end] for s in spans]
    assert "sk-TESTCANARY0123456789abcdef" in found
    assert "AKIAIOSFODNN7EXAMPLE" in found
    assert "admin:s3cr3tp4ss" in found
    assert "RealP4ssword!" in found
    assert "chat_key" not in found
    assert all("get_api_key" not in f for f in found)
    assert all("my_long_architectural_component_identifier_v2" not in f for f in found)
    assert all("0123456789abcdef0123456789abcdef" not in f for f in found)


def test_wordlist_filter_matches_boundaries_and_camelcase() -> None:
    text = "AcmeClientCo runs myAcmeClientCoService and acmeclientco_repo."
    ctx = FilterContext(wordlist_terms=["AcmeClientCo"])
    spans = WordlistFilter().detect(text, "text", ctx)
    matched = [text[s.start : s.end] for s in spans]
    assert len(matched) == 3


def test_presidio_filter_and_sg_nric_checksum() -> None:
    assert is_valid_sg_nric_fin("S1234567D") is True
    assert is_valid_sg_nric_fin("S1234567A") is False

    text = (
        "Contact Jordan Example at jordan.example@example.org, IP 10.20.30.40, "
        "host build01.internal, path C:\\Users\\jdoe\\repo, id S1234567D, fake S1234567A."
    )
    spans = PresidioFilter().detect(text, "markdown", FilterContext(presidio_model="en_core_web_lg"))
    by_cat = {(s.category, text[s.start : s.end]) for s in spans}
    assert ("pii", "Jordan Example") in by_cat
    assert ("pii", "jordan.example@example.org") in by_cat
    assert ("pii", "jdoe") in by_cat
    assert ("pii", "S1234567D") in by_cat
    assert ("pii", "S1234567A") not in by_cat
    assert ("infra_identifier", "10.20.30.40") in by_cat
    assert ("infra_identifier", "build01.internal") in by_cat

    author_spans = PresidioFilter().detect(
        "Maintainer: Jordan Example <jordan.example@example.org>",
        "markdown",
        FilterContext(presidio_model="en_core_web_lg"),
    )
    assert ("pii", "Jordan Example") in {
        (s.category, "Maintainer: Jordan Example <jordan.example@example.org>"[s.start : s.end])
        for s in author_spans
    }


def test_py_ast_filter_crlf_fstring_and_syntax_error() -> None:
    src = (
        "import json\r\n"
        "# comment line\r\n"
        "def compute_score(item_count):\r\n"
        '    msg = f"count={item_count}"\r\n'
        "    return len(json.dumps(msg))\r\n"
    )
    syms = build_python_project_symbols({"mod.py": src})
    ctx = FilterContext(project_symbols=syms)
    spans = PyAstFilter().detect(src, "python", ctx)
    assert spans is not None
    ids = {src[s.start : s.end] for s in spans if s.category == "code_identifier"}
    lits = [src[s.start : s.end] for s in spans if s.category == "comment_doc_literal"]
    assert "compute_score" in ids
    assert "item_count" in ids
    assert "json" not in ids
    assert "len" not in ids
    assert "# comment line" in lits
    assert 'f"count={item_count}"' in lits

    assert PyAstFilter().detect("def broken(:\n", "python", ctx) is None


def test_js_treesitter_with_utf8_and_skeleton_line_count() -> None:
    js = '// café note\nfunction renderPanel(panelData) {\n  console.log(window.location);\n  return panelData;\n}\n'
    syms = build_js_project_symbols({"ui.js": js})
    spans = JsTreeSitterFilter().detect(js, "javascript", FilterContext(project_symbols=syms))
    assert spans is not None
    ids = {js[s.start : s.end] for s in spans if s.category == "code_identifier"}
    lits = [js[s.start : s.end] for s in spans if s.category == "comment_doc_literal"]
    assert "renderPanel" in ids
    assert "panelData" in ids
    assert "console" not in ids
    assert "window" not in ids
    assert "// café note" in lits

    py = "def f(x):\n    y = x + 1\n    if y > 0:\n        return y\n    return 0\n"
    skel = make_python_skeleton(py)
    assert skel is not None
    assert len(skel.splitlines()) == len(py.splitlines())
    assert "def f(x):" in skel
    assert "y = x + 1" not in skel


def test_t2_presidio_spares_python_identifiers_and_dotted_attrs(tmp_path: Path) -> None:
    from testagent.privacy import EgressAuditor, EgressGuard, FilterPipeline, PermissionMatrix, TokenVault
    from testagent.contracts import CommandsConfig, ModelTask, TargetProfile, Tier

    src = (
        "def sync_ledger(conn, mod_doc_ids, m):\n"
        '    """Read ledger via conn using mod_doc_ids, CLOUD_HYDRATE_CONCURRENCY, and m.group(1)."""\n'
        "    # Author note: https://build.internal/api and Jordan Example\n"
        "    CLOUD_HYDRATE_CONCURRENCY = 4\n"
        "    ledger = m.group(1)\n"
        "    return (conn, ledger, mod_doc_ids, CLOUD_HYDRATE_CONCURRENCY)\n"
    )
    prof = TargetProfile(
        name="t2_fp",
        repo=str(tmp_path),
        commands=CommandsConfig(full_suite=["pytest"], targeted=["pytest"]),
    )
    matrix = PermissionMatrix.load()
    syms = build_python_project_symbols({"mod.py": src})
    with TokenVault("t2_fp", db_path=tmp_path / "vt2.db", salt=b"d" * 32) as vault:
        pipe = FilterPipeline(matrix=matrix, vault=vault, profile=prof, project_symbols=syms)
        auditor = EgressAuditor(matrix=matrix, presidio_model=prof.presidio_model)
        guard = EgressGuard(pipeline=pipe, auditor=auditor, file_reader=lambda _p: src)
        ep = type("Ep", (), {"id": "claude-cli", "tier": Tier.T2_ENTERPRISE})()
        prepared = guard.prepare(
            ModelTask(role="author", prompt="Write repro", payload_files=["mod.py"]),
            ep,  # type: ignore[arg-type]
        )
        assert "Jordan Example" not in prepared.task.prompt
        assert "build.internal" not in prepared.task.prompt
        assert "m.group(1)" in prepared.task.prompt
        assert "ledger" in prepared.task.prompt
