"""Offline tests for v0.7 X1 UiConfig.wait_until streaming SPA navigation strategy."""

from __future__ import annotations

from pathlib import Path
import sys
import time

from pydantic import ValidationError
import pytest

from testagent.contracts import CommandsConfig, TargetProfile, UiConfig, UiViewportConfig
from testagent.probes import ProbeContext, UiSmokeProbe
from testagent.store import FindingsStore
from testagent.ui import check_playwright_available

_STREAM_SERVER_PY = """
import http.server
import sys
import time

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass
    def do_GET(self):
        if self.path == "/sse":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            try:
                self.wfile.write(b"data: open\\n\\n")
                self.wfile.flush()
                time.sleep(8.0)
            except Exception:
                pass
            return
        body = (
            "<!doctype html><html><body>"
            "<h1>Streaming SPA</h1>"
            "<script>fetch('/sse').catch(() => {});</script>"
            "</body></html>"
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body)

http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
"""


def test_ui_config_wait_until_validation() -> None:
    with pytest.raises(ValidationError):
        UiConfig(wait_until="invalid_state")  # type: ignore[arg-type]


def test_wait_until_domcontentloaded_avoids_networkidle_stall_on_sse(tmp_path: Path) -> None:
    ok, reason = check_playwright_available()
    if not ok:
        pytest.skip(f"Playwright browser unavailable: {reason}")

    repo = tmp_path / "sse_repo"
    sb = tmp_path / "sse_sb"
    for d in (repo, sb):
        d.mkdir(parents=True, exist_ok=True)
        (d / "server.py").write_text(_STREAM_SERVER_PY, encoding="utf-8")

    prof = TargetProfile(
        name="v07_sse",
        repo=str(repo),
        commands=CommandsConfig(full_suite=["pytest", "-q"], targeted=["pytest", "-q"]),
        ui=UiConfig(
            start_cmd=[sys.executable, "server.py", "{port}"],
            ready_url="/",
            navigation_timeout_ms=3500,
            wait_until="domcontentloaded",
            routes=["/"],
            viewports=[UiViewportConfig(name="desktop", width=1024, height=700)],
        ),
    )

    with FindingsStore("v07_sse") as store:
        t0 = time.perf_counter()
        out = UiSmokeProbe().run(
            ProbeContext(profile=prof, exec_dir=sb, target_sha="ssesha1", run_id="r_sse", store=store)
        )
        elapsed = time.perf_counter() - t0
        assert out.status == "ok"
        assert "ui_navigation_timeout" not in {f.rule_id for f in out.findings}
        # Route sweep with wait_until="domcontentloaded" skips 3.5s networkidle stall.
        assert elapsed < 4.2
