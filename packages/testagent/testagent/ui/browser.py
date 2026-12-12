"""Playwright headless browser session with strict loopback network fence and telemetry."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
import importlib.util
import json
import os
from pathlib import Path
import re
import sys
import threading
from typing import Any, Iterator, Sequence
from urllib.parse import urlparse

from testagent.contracts import UiViewportConfig, is_loopback_host


class UiToolUnavailable(RuntimeError):
    """Raised when optional Playwright package or Chromium/browser binary is unavailable."""


@dataclass(frozen=True)
class ConsoleEntry:
    """Browser console error captured during UI verification."""

    level: str
    text: str
    location: str = ""


@dataclass(frozen=True)
class NetworkFailure:
    """Failed HTTP response or aborted same-origin network request."""

    url: str
    status: int | None
    method: str
    reason: str = ""


@dataclass(frozen=True)
class ApiResponseRecord:
    """Zero-content inventory of JSON keys returned by a same-origin API response."""

    path: str
    method: str
    status: int
    top_level_keys: list[str] = field(default_factory=list)
    all_keys: list[str] = field(default_factory=list)


@dataclass
class PageTelemetry:
    """Structured runtime telemetry collected over a BrowserContext lifetime."""

    page_errors: list[str] = field(default_factory=list)
    console_errors: list[ConsoleEntry] = field(default_factory=list)
    network_failures: list[NetworkFailure] = field(default_factory=list)
    blocked_external_origins: list[str] = field(default_factory=list)
    api_responses: list[ApiResponseRecord] = field(default_factory=list)
    document_headers: dict[str, dict[str, str]] = field(default_factory=dict)
    ws_errors: list[str] = field(default_factory=list)


def _extract_json_keys(obj: Any, *, max_depth: int = 4, limit: int = 100) -> tuple[list[str], list[str]]:
    """Collect structural key names from parsed JSON without retaining any scalar values."""
    top_keys: list[str] = []
    all_keys: list[str] = []
    seen_all: set[str] = set()

    def _walk(node: Any, depth: int) -> None:
        if depth > max_depth or len(all_keys) >= limit:
            return
        if isinstance(node, dict):
            for k, v in node.items():
                ks = str(k)
                if depth == 0 and ks not in top_keys:
                    top_keys.append(ks)
                if ks not in seen_all and len(all_keys) < limit:
                    seen_all.add(ks)
                    all_keys.append(ks)
                _walk(v, depth + 1)
        elif isinstance(node, list):
            for item in node[:10]:
                _walk(item, depth)

    _walk(obj, 0)
    return top_keys, all_keys


@dataclass
class ManagedPage:
    """Active Playwright page paired with its isolated context telemetry."""

    page: Any
    context: Any
    telemetry: PageTelemetry


_SHARED_LOCK = threading.Lock()
_SHARED_PW_CM: Any = None
_SHARED_PW: Any = None
_SHARED_BROWSER: Any = None
_SHARED_THREAD_ID: int | None = None


def _resolve_system_browser_kwargs() -> dict[str, Any] | None:
    """Return Playwright launch kwargs for system Chrome/Edge if present on disk."""
    chrome_candidates = (
        [
            Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            Path(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
        ]
        if sys.platform == "win32"
        else [
            Path("/usr/bin/google-chrome"),
            Path("/usr/bin/chromium"),
            Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
        ]
    )
    if any(p.is_file() for p in chrome_candidates):
        return {"channel": "chrome"}

    if sys.platform == "win32":
        edge_candidates = (
            Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
            Path(r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"),
        )
        if any(p.is_file() for p in edge_candidates):
            return {"channel": "msedge"}

    return None


def _resolve_browser_launch_kwargs(chromium_type: Any) -> dict[str, Any] | None:
    """Return Playwright launch kwargs for bundled Chromium or system Chrome/Edge, else None."""
    try:
        exe = Path(str(chromium_type.executable_path))
        if exe.is_file():
            return {}
    except Exception:
        pass

    return _resolve_system_browser_kwargs()


def check_playwright_available() -> tuple[bool, str]:
    """Check whether optional Playwright package and a supported Chromium binary are available."""
    if importlib.util.find_spec("playwright") is None:
        return False, "playwright_not_installed"
    if _resolve_system_browser_kwargs() is not None:
        return True, "ok"
    try:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as pw:
            kwargs = _resolve_browser_launch_kwargs(pw.chromium)
    except Exception as exc:
        return False, f"playwright_init_error:{type(exc).__name__}"
    if kwargs is None:
        return False, "chromium_binary_missing"
    return True, "ok"


def close_shared_browser() -> None:
    """Close any pooled headless Chromium instance created when TESTAGENT_REUSE_BROWSER=1."""
    global _SHARED_PW_CM, _SHARED_PW, _SHARED_BROWSER, _SHARED_THREAD_ID
    with _SHARED_LOCK:
        try:
            if _SHARED_BROWSER is not None:
                _SHARED_BROWSER.close()
        except Exception:
            pass
        finally:
            _SHARED_BROWSER = None
            _SHARED_THREAD_ID = None
            if _SHARED_PW_CM is not None:
                try:
                    _SHARED_PW_CM.__exit__(None, None, None)
                except Exception:
                    pass
                finally:
                    _SHARED_PW_CM = None
                    _SHARED_PW = None


class BrowserSession:
    """Context-managed Playwright Chromium session enforcing a loopback-only network fence."""

    def __init__(
        self,
        base_url: str,
        *,
        allow_non_loopback: bool = False,
        ignore_console_patterns: Sequence[str] = (),
        headless: bool = True,
    ) -> None:
        if not allow_non_loopback and not is_loopback_host(base_url):
            raise ValueError(f"BrowserSession refuses non-loopback base_url '{base_url}'")
        self.base_url = base_url.rstrip("/")
        self.allow_non_loopback = allow_non_loopback
        self._allowed_host = (urlparse(self.base_url).hostname or "").strip().lower()
        self._ignore_res = [re.compile(p) for p in ignore_console_patterns if p]
        self.headless = headless
        self._pw_cm: Any = None
        self._pw: Any = None
        self._browser: Any = None
        self._using_shared: bool = False

    def __enter__(self) -> "BrowserSession":
        if importlib.util.find_spec("playwright") is None:
            raise UiToolUnavailable("playwright is not installed (install optional requirements-ui.txt)")
        from playwright.sync_api import sync_playwright

        if os.environ.get("TESTAGENT_REUSE_BROWSER") == "1" and self.headless:
            global _SHARED_PW_CM, _SHARED_PW, _SHARED_BROWSER, _SHARED_THREAD_ID
            cur_tid = threading.get_ident()
            with _SHARED_LOCK:
                if _SHARED_BROWSER is not None and _SHARED_THREAD_ID == cur_tid:
                    try:
                        if _SHARED_BROWSER.is_connected():
                            self._browser = _SHARED_BROWSER
                            self._using_shared = True
                            return self
                    except Exception:
                        pass
                if _SHARED_BROWSER is None:
                    pw_cm = sync_playwright()
                    pw = pw_cm.__enter__()
                    launch_kwargs = _resolve_browser_launch_kwargs(pw.chromium)
                    if launch_kwargs is None:
                        pw_cm.__exit__(None, None, None)
                        raise UiToolUnavailable(
                            "No Chromium/Chrome/Edge browser binary found; run `python -m playwright install chromium`"
                        )
                    browser = pw.chromium.launch(headless=True, **launch_kwargs)
                    _SHARED_PW_CM = pw_cm
                    _SHARED_PW = pw
                    _SHARED_BROWSER = browser
                    _SHARED_THREAD_ID = cur_tid
                    self._browser = _SHARED_BROWSER
                    self._using_shared = True
                    return self

        self._pw_cm = sync_playwright()
        self._pw = self._pw_cm.__enter__()
        launch_kwargs = _resolve_browser_launch_kwargs(self._pw.chromium)
        if launch_kwargs is None:
            self._cleanup()
            raise UiToolUnavailable(
                "No Chromium/Chrome/Edge browser binary found; run `python -m playwright install chromium`"
            )
        self._browser = self._pw.chromium.launch(headless=self.headless, **launch_kwargs)
        return self

    def _is_origin_allowed(self, url: str) -> bool:
        parsed = urlparse(url)
        scheme = parsed.scheme.lower()
        if scheme in {"data", "blob", "about"}:
            return True
        if is_loopback_host(url):
            return True
        host = (parsed.hostname or "").strip().lower()
        return self.allow_non_loopback and bool(host) and host == self._allowed_host

    @contextmanager
    def open_page(
        self,
        viewport: UiViewportConfig | None = None,
        *,
        trace_path: Path | None = None,
        storage_state: Path | dict[str, Any] | None = None,
        fault_api_prefix: str | None = None,
    ) -> Iterator[ManagedPage]:
        """Open a fresh incognito BrowserContext + Page with network fence, CLS observer, and telemetry."""
        if self._browser is None:
            raise RuntimeError("BrowserSession must be used inside a `with` block")

        vp = viewport or UiViewportConfig(name="desktop", width=1440, height=900)
        telemetry = PageTelemetry()
        ctx_kwargs: dict[str, Any] = {
            "viewport": {"width": vp.width, "height": vp.height},
            "ignore_https_errors": True,
        }
        if storage_state is not None:
            ctx_kwargs["storage_state"] = str(storage_state) if isinstance(storage_state, Path) else storage_state
        context = self._browser.new_context(**ctx_kwargs)
        context.add_init_script(
            "(() => { window.__taCls = 0; "
            "try { new PerformanceObserver((l) => { for (const e of l.getEntries()) { if (!e.hadRecentInput) window.__taCls += e.value || 0; } }).observe({type:'layout-shift', buffered:true}); } catch (_) {} "
            "})();"
        )
        if trace_path is not None:
            context.tracing.start(screenshots=True, snapshots=True)

        def _route_fence(route: Any) -> None:
            req_url = str(route.request.url)
            if not self._is_origin_allowed(req_url):
                host = (urlparse(req_url).hostname or req_url).strip().lower()
                if host and host not in telemetry.blocked_external_origins:
                    telemetry.blocked_external_origins.append(host)
                route.abort("blockedbyclient")
                return
            if fault_api_prefix and urlparse(req_url).path.startswith(fault_api_prefix):
                route.fulfill(status=503, content_type="application/json", body='{"error":"chaos_injected_503"}')
                return
            route.continue_()

        context.route("**/*", _route_fence)
        page = context.new_page()

        def _on_pageerror(err: Any) -> None:
            telemetry.page_errors.append(str(err))

        def _on_console(msg: Any) -> None:
            if str(getattr(msg, "type", "")) != "error":
                return
            txt = str(getattr(msg, "text", ""))
            if any(pat.search(txt) for pat in self._ignore_res):
                return
            loc_obj = getattr(msg, "location", None) or {}
            loc_str = ""
            if isinstance(loc_obj, dict) and loc_obj.get("url"):
                loc_str = f"{loc_obj.get('url')}:{loc_obj.get('lineNumber', 0)}"
            telemetry.console_errors.append(ConsoleEntry(level="error", text=txt, location=loc_str))

        def _on_response(resp: Any) -> None:
            status = int(getattr(resp, "status", 0))
            url = str(getattr(resp, "url", ""))
            if fault_api_prefix and urlparse(url).path.startswith(fault_api_prefix) and status == 503:
                return
            if not self._is_origin_allowed(url):
                return
            method = str(getattr(resp.request, "method", "GET"))
            if status >= 400:
                telemetry.network_failures.append(
                    NetworkFailure(url=url, status=status, method=method, reason=f"http_{status}")
                )
            hdrs = {str(k).lower(): str(v) for k, v in (getattr(resp, "headers", None) or {}).items()}
            ctype = hdrs.get("content-type", "").lower()
            req_path = urlparse(url).path or "/"
            if "application/json" in ctype and len(telemetry.api_responses) < 100:
                try:
                    raw_txt = resp.text()
                    parsed_json = json.loads(raw_txt)
                    top_keys, all_keys = _extract_json_keys(parsed_json)
                    telemetry.api_responses.append(
                        ApiResponseRecord(
                            path=req_path,
                            method=method,
                            status=status,
                            top_level_keys=top_keys,
                            all_keys=all_keys,
                        )
                    )
                except Exception:
                    pass
            elif "text/html" in ctype and status < 400:
                tracked = (
                    "content-security-policy",
                    "x-content-type-options",
                    "x-frame-options",
                    "strict-transport-security",
                )
                telemetry.document_headers[req_path] = {h: hdrs[h] for h in tracked if h in hdrs}

        def _on_requestfailed(req: Any) -> None:
            url = str(getattr(req, "url", ""))
            failure = str(getattr(req, "failure", "") or "")
            if not self._is_origin_allowed(url) or "ERR_BLOCKED_BY_CLIENT" in failure or "blockedbyclient" in failure:
                return
            method = str(getattr(req, "method", "GET"))
            telemetry.network_failures.append(
                NetworkFailure(url=url, status=None, method=method, reason=failure or "requestfailed")
            )

        def _on_websocket(ws: Any) -> None:
            ws_url = str(getattr(ws, "url", ""))

            def _on_ws_err(err: Any) -> None:
                telemetry.ws_errors.append(f"{ws_url}: {err}")

            ws.on("socketerror", _on_ws_err)

        page.on("pageerror", _on_pageerror)
        page.on("console", _on_console)
        page.on("response", _on_response)
        page.on("requestfailed", _on_requestfailed)
        page.on("websocket", _on_websocket)

        try:
            yield ManagedPage(page=page, context=context, telemetry=telemetry)
        finally:
            try:
                if trace_path is not None:
                    trace_path.parent.mkdir(parents=True, exist_ok=True)
                    context.tracing.stop(path=str(trace_path))
            finally:
                context.close()

    def _cleanup(self) -> None:
        if self._using_shared:
            self._browser = None
            self._using_shared = False
            return
        try:
            if self._browser is not None:
                self._browser.close()
        finally:
            self._browser = None
            if self._pw_cm is not None:
                try:
                    self._pw_cm.__exit__(None, None, None)
                finally:
                    self._pw_cm = None
                    self._pw = None

    def __exit__(self, *args: object) -> None:
        self._cleanup()
