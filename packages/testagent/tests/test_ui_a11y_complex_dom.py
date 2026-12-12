"""Offline tests for v0.6 W3: WCAG contrast, Tab traps, Shadow DOM / iframe snapshot, and file upload replay."""

from __future__ import annotations

from pathlib import Path
import sys

import pytest

from testagent.contracts import CommandsConfig, TargetProfile, UiConfig, UiViewportConfig
from testagent.probes import ProbeContext, UiSmokeProbe
from testagent.store import FindingsStore
from testagent.ui import (
    BrowserSession,
    SandboxAppServer,
    SyntheticTestDataFactory,
    UiActionStep,
    capture_aria_snapshot,
    check_playwright_available,
    compile_playwright_repro_script,
    create_synthetic_upload_fixture,
    execute_action_step,
)

_COMPLEX_A11Y_SERVER_PY = '''
import http.server
import sys

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass
    def do_GET(self):
        if self.path == "/frame":
            body = """<!doctype html><html><body>
<button id="frameBtn" type="button">Inside Frame</button>
</body></html>"""
        else:
            body = """<!doctype html><html><head><title>A11y & Shadow</title>
<style>
  body { background: #ffffff; color: #111111; margin: 16px; }
  .bad-btn { color: #cccccc; background: #ffffff; border: 1px solid #eeeeee; font-size: 14px; }
  .good-btn { color: #111111; background: #ffffff; border: 1px solid #111111; font-size: 14px; }
</style></head><body>
<h1>Upload & Contrast</h1>
<button class="bad-btn" type="button">Faint Action</button>
<button class="good-btn" type="button">Sharp Action</button>
<form>
  <label for="docFile">Attach CSV</label>
  <input id="docFile" name="doc_file" type="file" accept=".csv" />
</form>
<div id="shadowHost"></div>
<iframe src="/frame" width="200" height="60"></iframe>
<script>
  const host = document.getElementById('shadowHost');
  const sr = host.attachShadow({mode: 'open'});
  sr.innerHTML = '<button id="shadowBtn" type="button">Inside Shadow</button>';
</script>
</body></html>"""
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))

http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
'''


def test_wcag_contrast_shadow_iframe_and_file_upload_replay(tmp_path: Path) -> None:
    ok, reason = check_playwright_available()
    if not ok:
        pytest.skip(f"Playwright browser unavailable: {reason}")

    repo = tmp_path / "a11y_repo"
    sb = tmp_path / "a11y_sb"
    for d in (repo, sb):
        d.mkdir(parents=True, exist_ok=True)
        (d / "server.py").write_text(_COMPLEX_A11Y_SERVER_PY, encoding="utf-8")

    prof = TargetProfile(
        name="v06_a11y",
        repo=str(repo),
        commands=CommandsConfig(full_suite=["pytest", "-q"], targeted=["pytest", "-q"]),
        ui=UiConfig(
            start_cmd=[sys.executable, "server.py", "{port}"],
            ready_url="/",
            routes=["/"],
            viewports=[UiViewportConfig(name="desktop", width=1024, height=700)],
        ),
    )

    with FindingsStore("v06_a11y") as store:
        out = UiSmokeProbe().run(
            ProbeContext(profile=prof, exec_dir=sb, target_sha="a11ysha", run_id="r_a11y", store=store)
        )
        assert out.status == "ok"
        contrast_findings = [f for f in out.findings if f.rule_id == "ui_a11y_contrast"]
        assert len(contrast_findings) == 1
        detail = contrast_findings[0].evidence[0].detail
        assert "Faint Action" in detail
        assert "Sharp Action" not in detail

        with SandboxAppServer(prof, sb) as base_url:
            with BrowserSession(base_url) as bs:
                with bs.open_page(UiViewportConfig(name="desktop", width=1024, height=700)) as mp:
                    mp.page.goto(f"{base_url}/", wait_until="networkidle")
                    snap = capture_aria_snapshot(mp.page)
                    names = {n.name for n in snap.nodes}
                    assert "Inside Shadow" in names
                    assert "Inside Frame" in names

                    file_node = next(n for n in snap.nodes if n.input_type == "file")
                    fixture_file = create_synthetic_upload_fixture(tmp_path / "fixtures", accept=file_node.accept)
                    step = execute_action_step(
                        mp.page,
                        UiActionStep(action="set_input_files", ref=file_node.ref, value=str(fixture_file)),
                        snap,
                    )
                    assert step.selector == "#docFile"
                    val_after = mp.page.evaluate("() => document.getElementById('docFile').value")
                    assert "upload_sample.csv" in val_after

                    compiled = compile_playwright_repro_script([step], start_route="/")
                    assert "set_input_files" in compiled
                    assert "#docFile" in compiled
