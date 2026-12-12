"""Tests for privacy file and language classification."""

from __future__ import annotations

from testagent.contracts import CommandsConfig, FilesConfig, TargetProfile
from testagent.privacy.classify import classify_file


def _profile() -> TargetProfile:
    return TargetProfile(
        name="demo",
        repo="C:/dev/demo",
        commands=CommandsConfig(full_suite=["pytest"], targeted=["pytest"]),
        files=FilesConfig(
            secret_file=["**/*.key", "ICA Key.txt", "**/.env*"],
            client_data=["data/eval_private/**", "data/**/*.db"],
            public_oss=["static/vendor/**"],
        ),
    )


def test_classify_globs_precedence_and_languages() -> None:
    prof = _profile()
    c1 = classify_file("secrets.key", prof)
    assert c1.category == "secret_file"

    c2 = classify_file("nested/dir/api.key", prof)
    assert c2.category == "secret_file"

    c3 = classify_file("data/eval_private/doc.txt", prof)
    assert c3.category == "client_data"

    c4 = classify_file("data/kb.db", prof)
    assert c4.category == "client_data"

    c5 = classify_file("static/vendor/d3.js", prof)
    assert c5.category == "public_oss"
    assert c5.language == "javascript"

    c6 = classify_file("core/ontology.py", prof)
    assert c6.category == "code_logic"
    assert c6.language == "python"
    assert c6.has_code_identifiers is True

    c7 = classify_file("AGENTS.md", prof)
    assert c7.category == "code_logic"
    assert c7.language == "markdown"
    assert c7.has_code_identifiers is False

    c8 = classify_file("static/style.css", prof)
    assert c8.category == "code_logic"
    assert c8.language == "text"
    assert c8.has_code_identifiers is True
