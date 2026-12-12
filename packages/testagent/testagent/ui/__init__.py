"""UI/UX sandbox app-server, Playwright browser session, and ARIA snapshot utilities."""

from testagent.ui.browser import (
    ApiResponseRecord,
    BrowserSession,
    ConsoleEntry,
    ManagedPage,
    NetworkFailure,
    PageTelemetry,
    UiToolUnavailable,
    check_playwright_available,
    close_shared_browser,
)
from testagent.ui.feature_map import (
    FeatureMapCoverage,
    compute_coverage,
    crawl_feature_map,
    get_feature_map_path,
    load_feature_map,
    mine_static_ui_seeds,
    render_feature_map_mermaid,
    save_feature_map,
    select_impacted_routes,
    shortest_precondition_path,
)
from testagent.ui.replay import (
    UiActionStep,
    compile_playwright_repro_script,
    execute_action_step,
    replay_feature_map_path,
    resolve_portable_selector,
)
from testagent.ui.server import SandboxAppServer, allocate_ephemeral_port, resolve_sandbox_python_executable
from testagent.ui.smells import UI_SMELL_AUDIT_JS, UiSmellFinding, evaluate_ui_smell_audit
from testagent.ui.snapshot import AriaNode, AriaSnapshot, capture_aria_snapshot
from testagent.ui.test_data import SyntheticTestDataFactory, create_synthetic_upload_fixture

__all__ = [
    "ApiResponseRecord",
    "AriaNode",
    "AriaSnapshot",
    "BrowserSession",
    "ConsoleEntry",
    "FeatureMapCoverage",
    "ManagedPage",
    "NetworkFailure",
    "PageTelemetry",
    "SandboxAppServer",
    "SyntheticTestDataFactory",
    "UI_SMELL_AUDIT_JS",
    "UiActionStep",
    "UiSmellFinding",
    "UiToolUnavailable",
    "allocate_ephemeral_port",
    "capture_aria_snapshot",
    "check_playwright_available",
    "close_shared_browser",
    "compile_playwright_repro_script",
    "compute_coverage",
    "crawl_feature_map",
    "create_synthetic_upload_fixture",
    "evaluate_ui_smell_audit",
    "execute_action_step",
    "get_feature_map_path",
    "load_feature_map",
    "mine_static_ui_seeds",
    "render_feature_map_mermaid",
    "replay_feature_map_path",
    "resolve_portable_selector",
    "resolve_sandbox_python_executable",
    "save_feature_map",
    "select_impacted_routes",
    "shortest_precondition_path",
]
