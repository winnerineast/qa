"""Offline tests for v0.7 X3: drag_and_drop, fill_richtext, open_popup, and WebSocket error telemetry."""

from __future__ import annotations

from pathlib import Path
import socket
import sys

import pytest

from testagent.contracts import CommandsConfig, TargetProfile, UiConfig, UiViewportConfig
from testagent.probes import ProbeContext, UiSmokeProbe
from testagent.store import FindingsStore
from testagent.ui import (
    BrowserSession,
    SandboxAppServer,
    UiActionStep,
    capture_aria_snapshot,
    check_playwright_available,
    compile_playwright_repro_script,
    execute_action_step,
)

def _unused_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


_COMPLEX_INTERACT_SERVER_PY = '''
import http.server
import os
import sys

DEAD_WS_PORT = os.environ.get("TEST_DEAD_WS_PORT", "1")

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass
    def do_GET(self):
        if self.path == "/popup":
            body = b"<!doctype html><html><body><h1>Popup Ready</h1></body></html>"
        else:
            body = f"""<!doctype html><html><head><title>Complex Interactions</title></head><body>
<div id="dragSrc" draggable="true" aria-label="Drag Item" style="width:80px;height:30px;background:#ccc;">Drag Item</div>
<div id="dropDst" style="width:120px;height:60px;border:1px solid #333;">Drop Target</div>
<div id="dropStatus">Waiting</div>
<div id="editor" contenteditable="true" aria-label="Notes Editor" style="min-height:30px;border:1px solid #999;"></div>
<div id="editorVal"></div>
<a id="popLink" href="/popup" target="_blank">Open Help</a>
<script>
  const src = document.getElementById('dragSrc');
  const dst = document.getElementById('dropDst');
  dst.addEventListener('dragover', (e) => e.preventDefault());
  dst.addEventListener('drop', (e) => {{
    e.preventDefault();
    document.getElementById('dropStatus').innerText = 'Dropped';
  }});
  document.getElementById('editor').addEventListener('input', (e) => {{
    document.getElementById('editorVal').innerText = e.target.innerText;
  }});
  try {{
    const ws = new WebSocket('ws://127.0.0.1:' + {DEAD_WS_PORT} + '/ws');
    ws.onerror = () => {{}};
  }} catch (e) {{}}
</script>
</body></html>""".encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body)

http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
'''


def test_drag_richtext_popup_and_websocket_telemetry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ok, reason = check_playwright_available()
    if not ok:
        pytest.skip(f"Playwright browser unavailable: {reason}")

    dead_port = _unused_port()
    monkeypatch.setenv("TEST_DEAD_WS_PORT", str(dead_port))

    repo = tmp_path / "x3_repo"
    sb = tmp_path / "x3_sb"
    for d in (repo, sb):
        d.mkdir(parents=True, exist_ok=True)
        (d / "server.py").write_text(_COMPLEX_INTERACT_SERVER_PY, encoding="utf-8")

    prof = TargetProfile(
        name="v07_x3",
        repo=str(repo),
        commands=CommandsConfig(full_suite=["pytest", "-q"], targeted=["pytest", "-q"]),
        ui=UiConfig(
            start_cmd=[sys.executable, "server.py", "{port}"],
            ready_url="/",
            routes=["/"],
            viewports=[UiViewportConfig(name="desktop", width=1024, height=700)],
            env={"TEST_DEAD_WS_PORT": str(dead_port)},
        ),
    )

    with FindingsStore("v07_x3") as store:
        out = UiSmokeProbe().run(
            ProbeContext(profile=prof, exec_dir=sb, target_sha="x3sha", run_id="r_x3", store=store)
        )
        assert out.status == "ok"
        assert any(f.rule_id == "ui_websocket_error" for f in out.findings)

        with SandboxAppServer(prof, sb) as base_url:
            with BrowserSession(base_url) as bs:
                with bs.open_page(UiViewportConfig(name="desktop", width=1024, height=700)) as mp:
                    mp.page.goto(f"{base_url}/", wait_until="domcontentloaded")
                    snap = capture_aria_snapshot(mp.page)
                    drag_node = next(n for n in snap.nodes if "Drag Item" in n.name)
                    ed_node = next(n for n in snap.nodes if n.name == "Notes Editor")
                    pop_node = next(n for n in snap.nodes if n.name == "Open Help")
                    assert ed_node.role == "textbox"

                    s1 = execute_action_step(
                        mp.page,
                        UiActionStep(action="drag_and_drop", ref=drag_node.ref, value="#dropDst"),
                        snap,
                    )
                    assert mp.page.inner_text("#dropStatus").strip() == "Dropped"

                    s2 = execute_action_step(
                        mp.page,
                        UiActionStep(action="fill_richtext", ref=ed_node.ref, value="Rich body note"),
                        snap,
                    )
                    assert mp.page.inner_text("#editorVal").strip() == "Rich body note"

                    s3 = execute_action_step(
                        mp.page,
                        UiActionStep(action="open_popup", ref=pop_node.ref, assertion_text="Popup Ready"),
                        snap,
                    )

                    script = compile_playwright_repro_script([s1, s2, s3], start_route="/")
                    assert ".drag_to(" in script
                    assert "dispatchEvent(new Event('input'" in script
                    assert "expect_popup(" in script
