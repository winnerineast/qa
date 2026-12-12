"""Offline tests for v0.4 Milestone U4 deterministic UiSmokeProbe and visual baselines."""

from __future__ import annotations

from pathlib import Path
import subprocess
import sys

import pytest

from testagent.contracts import CommandsConfig, TargetProfile, UiConfig, UiViewportConfig
from testagent.probes import PROBE_REGISTRY, ProbeContext, UiSmokeProbe
from testagent.store import FindingsStore
from testagent.ui import check_playwright_available

_BUGGY_SMOKE_SERVER_PY = '''
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sys

RED_FLAG = Path("alt_theme.flag")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return
    def _send(self, code: int, body: str, ctype: str = "text/html; charset=utf-8"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))
    def do_GET(self):
        if self.path == "/missing.png" or self.path == "/api/status":
            self._send(404 if self.path == "/missing.png" else 500, '{"err": true}', "application/json")
            return
        bg = "#ff0000" if RED_FLAG.exists() else "#ffffff"
        body = f"""<!doctype html><html><head><title>Smoke App</title>
<style>
  body {{ margin: 0; background: {bg}; }}
  .wide {{ width: 900px; height: 20px; background: #eee; }}
  .wrap {{ position: relative; width: 220px; height: 50px; }}
  #payBtn {{ position: absolute; left: 0; top: 0; width: 120px; height: 40px; z-index: 1; }}
  #overlay {{ position: absolute; left: 0; top: 0; width: 140px; height: 50px; z-index: 10; background: rgba(0,0,0,0.4); }}
</style></head><body>
<h1>App</h1>
<div class="wide">wide bar</div>
<div class="wrap">
  <button id="payBtn" type="button">Pay</button>
  <div id="overlay">overlay</div>
</div>
<input type="text" name="unlabeled_field" />
<div onclick="void(0)">Fake Button</div>
<img src="/missing.png" alt="broken" />
<script>
  console.error("smoke console failure");
  fetch("/api/status");
  setTimeout(() => {{ throw new Error("uncaught ui error"); }}, 10);
</script>
</body></html>"""
        self._send(200, body)

if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
'''


def test_ui_smoke_skipped_and_tool_unavailable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    prof_empty = TargetProfile(
        name="u4_none",
        repo=str(tmp_path),
        commands=CommandsConfig(full_suite=["pytest", "-q"], targeted=["pytest", "-q"]),
    )
    with FindingsStore("u4_none") as store:
        out_skip = UiSmokeProbe().run(
            ProbeContext(profile=prof_empty, exec_dir=tmp_path, target_sha="aaa", run_id="r0", store=store)
        )
        assert out_skip.status == "skipped_by_policy"
        assert "ui_smoke" in PROBE_REGISTRY

        prof_ui = prof_empty.model_copy(
            update={"ui": UiConfig(start_cmd=[sys.executable, "server.py", "{port}"])}
        )
        monkeypatch.setattr(
            "testagent.probes.ui_smoke.check_playwright_available",
            lambda: (False, "playwright_not_installed"),
        )
        out_unavail = UiSmokeProbe().run(
            ProbeContext(profile=prof_ui, exec_dir=tmp_path, target_sha="aaa", run_id="r1", store=store)
        )
        assert out_unavail.status == "tool_unavailable"
        assert out_unavail.summary["reason"] == "playwright_not_installed"


def test_ui_smoke_detects_crashes_layout_a11y_and_visual_regression(tmp_path: Path) -> None:
    ok, reason = check_playwright_available()
    if not ok:
        pytest.skip(f"Playwright browser unavailable in environment: {reason}")

    repo = tmp_path / "smoke_repo"
    sb = tmp_path / "smoke_sb"
    for d in (repo, sb):
        d.mkdir(parents=True, exist_ok=True)
        (d / "server.py").write_text(_BUGGY_SMOKE_SERVER_PY, encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)

    prof = TargetProfile(
        name="u4_smoke",
        repo=str(repo),
        commands=CommandsConfig(full_suite=["pytest", "-q"], targeted=["pytest", "-q"]),
        ui=UiConfig(
            start_cmd=[sys.executable, "server.py", "{port}"],
            ready_url="/",
            routes=["/"],
            viewports=[UiViewportConfig(name="mobile", width=390, height=640)],
        ),
    )

    with FindingsStore("u4_smoke") as store:
        out1 = UiSmokeProbe().run(
            ProbeContext(profile=prof, exec_dir=sb, target_sha="sha_111111111111", run_id="r_s1", store=store)
        )
        assert out1.status == "ok"
        rules = {f.rule_id for f in out1.findings}
        assert {
            "ui_page_error",
            "ui_console_error",
            "ui_network_error",
            "ui_broken_image",
            "ui_horizontal_overflow",
            "ui_element_occluded",
            "ui_missing_label",
            "ui_keyboard_unreachable",
        }.issubset(rules)

        # Flip background from white to red on a new SHA -> triggers visual regression diff > 5%
        (sb / "alt_theme.flag").write_text("1", encoding="utf-8")
        out2 = UiSmokeProbe().run(
            ProbeContext(profile=prof, exec_dir=sb, target_sha="sha_222222222222", run_id="r_s2", store=store)
        )
        assert out2.summary["visual_regressions"] >= 1
        assert any(f.rule_id == "ui_visual_regression" for f in out2.findings)
