"""Global pytest fixtures isolating all TestAgent state into tmp_path."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Iterator

import pytest

from testagent.ui.browser import close_shared_browser


_SLOW_TEST_FILES = frozenset(
    {
        "test_agent_cli.py",
        "test_auditor.py",
        "test_brief_patch.py",
        "test_claim_verifier.py",
        "test_cli_run.py",
        "test_filters.py",
        "test_fix_loop.py",
        "test_leak_corpus.py",
        "test_line_edges.py",
        "test_line_preservation.py",
        "test_mcp_server.py",
        "test_phase6_probes.py",
        "test_polyglot_e2e.py",
        "test_presidio_fail_closed.py",
        "test_probes.py",
        "test_rehydrate.py",
        "test_roundtrip.py",
        "test_router_guard.py",
        "test_sandbox.py",
        "test_v05_ops.py",
        "test_v06_ops_and_perf.py",
    }
)


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    """Auto-tag UI tests (`ui`) and heavy Presidio/sandbox suites (`slow`) for layered test runs."""
    for item in items:
        fname = Path(str(item.fspath)).name
        if fname.startswith("test_ui_"):
            item.add_marker(pytest.mark.ui)
        if fname in _SLOW_TEST_FILES:
            item.add_marker(pytest.mark.slow)


@pytest.fixture(scope="session", autouse=True)
def _reuse_headless_browser_for_tests() -> Iterator[None]:
    """Share one headless Chromium browser binary per test session (isolated contexts per page)."""
    prev = os.environ.get("TESTAGENT_REUSE_BROWSER")
    os.environ["TESTAGENT_REUSE_BROWSER"] = "1"
    try:
        yield
    finally:
        close_shared_browser()
        if prev is None:
            os.environ.pop("TESTAGENT_REUSE_BROWSER", None)
        else:
            os.environ["TESTAGENT_REUSE_BROWSER"] = prev


@pytest.fixture(autouse=True)
def _isolate_testagent_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Ensure tests never read or write real user state or models.toml."""
    home = tmp_path / "testagent_home"
    home.mkdir(parents=True, exist_ok=True)
    models_file = tmp_path / "models.toml"
    models_file.write_text(
        '[[endpoint]]\nid = "mock-t0"\ntier = "T0_LOCAL"\ndriver = "mock"\n'
        'model = "mock-local"\nroles = ["triage", "review", "judge", "author"]\n'
        'family = "mock"\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("TESTAGENT_HOME", str(home))
    monkeypatch.setenv("TESTAGENT_MODELS", str(models_file))
