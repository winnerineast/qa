"""Offline tests for v0.6 W2 visual baselines: mask_selectors, diff PNGs, and approve-baseline CLI."""

from __future__ import annotations

import json
from pathlib import Path
import sys

import pytest

from testagent import cli
from testagent.contracts import CommandsConfig, RunRecord, TargetProfile, UiConfig, UiViewportConfig
from testagent.feedback import write_report
from testagent.paths import get_target_dir
from testagent.probes import ProbeContext, UiSmokeProbe
from testagent.store import FindingsStore
from testagent.ui import check_playwright_available

_DYNAMIC_VISUAL_SERVER_PY = '''
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sys

COUNTER_FILE = Path("counter.txt")
ALT_BANNER = Path("alt_banner.flag")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return
    def do_GET(self):
        n = int(COUNTER_FILE.read_text(encoding="utf-8")) + 1 if COUNTER_FILE.exists() else 1
        COUNTER_FILE.write_text(str(n), encoding="utf-8")
        banner_bg = "#c5221f" if ALT_BANNER.exists() else "#1a73e8"
        banner_h = "180px" if ALT_BANNER.exists() else "40px"
        clock_bg = "#fbbc04" if n % 2 == 0 else "#34a853"
        body = f"""<!doctype html><html><head><title>Visual App</title>
<style>
  body {{ margin: 0; font-family: sans-serif; background: #ffffff; color: #111111; }}
  .clock {{ width: 320px; height: 140px; background: {clock_bg}; font-size: 28px; color: #ffffff; }}
  .banner {{ width: 320px; height: {banner_h}; background: {banner_bg}; color: #ffffff; }}
</style></head><body>
<div class="clock">Tick {n}</div>
<div class="banner">Static Banner</div>
</body></html>"""
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))

if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
'''


def test_mask_selectors_diff_png_and_approve_baseline_cli(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ok, reason = check_playwright_available()
    if not ok:
        pytest.skip(f"Playwright browser unavailable: {reason}")

    repo = tmp_path / "vis_base_repo"
    sb = tmp_path / "vis_base_sb"
    for d in (repo, sb):
        d.mkdir(parents=True, exist_ok=True)
        (d / "server.py").write_text(_DYNAMIC_VISUAL_SERVER_PY, encoding="utf-8")

    # 1. Without mask_selectors: changing .clock triggers ui_visual_regression + diff PNG + report section.
    prof_unmasked = TargetProfile(
        name="v06_vis_unmasked",
        repo=str(repo),
        commands=CommandsConfig(full_suite=["pytest", "-q"], targeted=["pytest", "-q"]),
        ui=UiConfig(
            start_cmd=[sys.executable, "server.py", "{port}"],
            ready_url="/",
            routes=["/"],
            viewports=[UiViewportConfig(name="mobile", width=360, height=400)],
        ),
    )
    with FindingsStore(prof_unmasked.name) as store:
        UiSmokeProbe().run(ProbeContext(profile=prof_unmasked, exec_dir=sb, target_sha="sha_u1", run_id="ru1", store=store))
        out_u2 = UiSmokeProbe().run(ProbeContext(profile=prof_unmasked, exec_dir=sb, target_sha="sha_u2", run_id="ru2", store=store))
        assert out_u2.summary["visual_regressions"] == 1
        assert any(f.rule_id == "ui_visual_regression" for f in out_u2.findings)
        diffs = out_u2.summary["visual_diff_artifacts"]
        assert len(diffs) == 1
        assert Path(diffs[0]["diff"]).is_file()
        md_path, _ = write_report(
            get_target_dir(prof_unmasked.name) / "runs" / "ru2",
            RunRecord(run_id="ru2", target=prof_unmasked.name, target_sha="sha_u2"),
            [out_u2],
            store,
        )
        assert "## Visual Regression Diffs" in md_path.read_text(encoding="utf-8")

    # 2. With mask_selectors=[".clock"]: clock jitter produces 0 visual_regressions; banner shift still triggers until approved.
    prof_masked = TargetProfile(
        name="v06_vis_masked",
        repo=str(repo),
        commands=CommandsConfig(full_suite=["pytest", "-q"], targeted=["pytest", "-q"]),
        ui=UiConfig(
            start_cmd=[sys.executable, "server.py", "{port}"],
            ready_url="/",
            routes=["/"],
            mask_selectors=[".clock"],
            viewports=[UiViewportConfig(name="mobile", width=360, height=400)],
        ),
    )
    with FindingsStore(prof_masked.name) as store:
        UiSmokeProbe().run(ProbeContext(profile=prof_masked, exec_dir=sb, target_sha="sha_m1", run_id="rm1", store=store))
        out_m2 = UiSmokeProbe().run(ProbeContext(profile=prof_masked, exec_dir=sb, target_sha="sha_m2", run_id="rm2", store=store))
        assert out_m2.summary["visual_regressions"] == 0

        # Intentional banner layout change causes regression and saves report for approve-baseline CLI.
        (sb / "alt_banner.flag").write_text("1", encoding="utf-8")
        out_m3 = UiSmokeProbe().run(ProbeContext(profile=prof_masked, exec_dir=sb, target_sha="sha_m3", run_id="rm3", store=store))
        assert out_m3.summary["visual_regressions"] == 1
        run_rec = RunRecord(run_id="rm3", target=prof_masked.name, target_sha="sha_m3")
        store.start_run(run_rec)
        write_report(get_target_dir(prof_masked.name) / "runs" / "rm3", run_rec, [out_m3], store)

    monkeypatch.setattr(cli, "load_target_profile", lambda _t: prof_masked)
    rc = cli.main(["ui", "approve-baseline", "--target", prof_masked.name, "--sha", "sha_m3"])
    assert rc == 0
    assert "Approved" in capsys.readouterr().out

    with FindingsStore(prof_masked.name) as store:
        out_m4 = UiSmokeProbe().run(ProbeContext(profile=prof_masked, exec_dir=sb, target_sha="sha_m4", run_id="rm4", store=store))
        assert out_m4.summary["visual_regressions"] == 0
