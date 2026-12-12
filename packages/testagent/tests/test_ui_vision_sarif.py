"""Offline tests for T0_LOCAL multimodal UiVisionProbe, SARIF 2.1.0 export, and CI gate."""

from __future__ import annotations

import base64
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import subprocess
import sys
import threading

import pytest

from testagent import cli
from testagent.contracts import (
    BudgetConfig,
    CommandsConfig,
    Evidence,
    Finding,
    ModelEndpoint,
    ModelResult,
    ModelTask,
    RunRecord,
    TargetProfile,
    Tier,
    UiConfig,
    UiViewportConfig,
)
from testagent.feedback import build_sarif_log, compute_ci_gate_exit_code, write_sarif_report
from testagent.gateway.budget import BudgetTracker
from testagent.gateway.drivers.openai_compat import OpenAICompatDriver
from testagent.gateway.router import PassThroughGuard, TieredRouter
from testagent.paths import get_target_dir
from testagent.probes import ProbeContext, ProbeOutcome, UiVisionProbe, make_fingerprint
from testagent.protocols.sarif import parse_sarif
from testagent.store import FindingsStore
from testagent.ui import check_playwright_available

_VISION_SERVER_PY = """
import http.server
import sys

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(b"<!doctype html><html><body><h1>Home</h1><button class='cta-btn'>Submit</button></body></html>")

http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
"""


class _StubVisionDriver:
    def invoke(self, endpoint: ModelEndpoint, task: ModelTask, api_key: str | None = None) -> ModelResult:
        assert len(task.payload_images) == 1
        assert Path(task.payload_images[0]).is_file()
        return ModelResult(
            text=json.dumps(
                {
                    "defects": [
                        {
                            "title": "Submit button clips label at right edge",
                            "detail": "Text overflow clipped inside fixed container",
                            "severity": "medium",
                            "selector": ".cta-btn",
                        }
                    ]
                }
            ),
            endpoint_id=endpoint.id,
            tier=endpoint.tier,
            model=endpoint.model,
            tokens_in=50,
            tokens_out=30,
        )


def test_openai_compat_driver_encodes_multimodal_images(tmp_path: Path) -> None:
    captured: list[dict[str, object]] = []

    class _MockChatHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            pass

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            captured.append(body)
            resp = {
                "choices": [{"message": {"content": '{"defects": []}'}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5},
            }
            raw = json.dumps(resp).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde"
    img = tmp_path / "shot.png"
    img.write_bytes(png_bytes)

    server = HTTPServer(("127.0.0.1", 0), _MockChatHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        driver = OpenAICompatDriver()
        ep = ModelEndpoint(
            id="local_vlm",
            tier=Tier.T0_LOCAL,
            driver="ollama",
            model="qwen2.5-vl",
            base_url=f"http://127.0.0.1:{port}",
            roles=["review"],
            family="qwen",
        )
        driver.invoke(
            ep,
            ModelTask(role="review", prompt="Inspect UI", payload_images=[str(img)], prompt_kind="ui_dom_tree"),
        )
        driver.invoke(
            ep,
            ModelTask(role="review", prompt="Text only"),
        )
    finally:
        server.shutdown()
        server.server_close()

    assert len(captured) == 2
    mm_content = captured[0]["messages"][-1]["content"]  # type: ignore[index]
    assert isinstance(mm_content, list)
    assert mm_content[0] == {"type": "text", "text": "Inspect UI"}
    img_url = mm_content[1]["image_url"]["url"]
    assert img_url == f"data:image/png;base64,{base64.b64encode(png_bytes).decode('ascii')}"
    assert captured[1]["messages"][-1]["content"] == "Text only"  # type: ignore[index]


def test_ui_vision_probe_t1_ceiling_and_local_execution(tmp_path: Path) -> None:
    repo = tmp_path / "vis_repo"
    sb = tmp_path / "vis_sb"
    for d in (repo, sb):
        d.mkdir(parents=True, exist_ok=True)
        (d / "server.py").write_text(_VISION_SERVER_PY, encoding="utf-8")

    prof = TargetProfile(
        name="v4_vision",
        repo=str(repo),
        commands=CommandsConfig(full_suite=["pytest", "-q"], targeted=["pytest", "-q"]),
        ui=UiConfig(
            start_cmd=[sys.executable, "server.py", "{port}"],
            ready_url="/",
            routes=["/"],
            viewports=[UiViewportConfig(name="desktop", width=1280, height=720)],
        ),
    )

    with FindingsStore("v4_vision") as store:
        # 1. T2/T3-only router must be skipped by hard T1 ceiling even when ctx.max_tier is T3_PUBLIC.
        t2_only_router = TieredRouter(
            endpoints=[
                ModelEndpoint(
                    id="corp_vlm",
                    tier=Tier.T2_ENTERPRISE,
                    driver="openai_compat",
                    model="corp-vl",
                    base_url="http://127.0.0.1:9",
                    roles=["review"],
                    family="corp",
                )
            ],
            drivers={"openai_compat": _StubVisionDriver()},
            guard=PassThroughGuard(),
            budget=BudgetTracker(BudgetConfig()),
            store=store,
            run_id="r_skip",
        )
        skip_out = UiVisionProbe().run(
            ProbeContext(
                profile=prof,
                exec_dir=sb,
                target_sha="v4sha111",
                run_id="r_skip",
                store=store,
                router=t2_only_router,
                min_tier=Tier.T0_LOCAL,
                max_tier=Tier.T3_PUBLIC,
            )
        )
        assert skip_out.status == "skipped_by_policy"
        assert skip_out.summary["reason"] == "no_local_or_t1_vision_endpoint"
        assert skip_out.summary["effective_max_tier"] == "T1_TRUSTED_HOST"

        ok, reason = check_playwright_available()
        if not ok:
            pytest.skip(f"Playwright browser unavailable: {reason}")

        # 2. T0_LOCAL vision endpoint succeeds and emits unconfirmed ui_defect finding.
        local_router = TieredRouter(
            endpoints=[
                ModelEndpoint(
                    id="local_vlm",
                    tier=Tier.T0_LOCAL,
                    driver="ollama",
                    model="qwen2.5-vl",
                    base_url="http://127.0.0.1:11434",
                    roles=["review"],
                    family="qwen",
                )
            ],
            drivers={"ollama": _StubVisionDriver()},
            guard=PassThroughGuard(),
            budget=BudgetTracker(BudgetConfig()),
            store=store,
            run_id="r_vis",
        )
        vis_out = UiVisionProbe().run(
            ProbeContext(
                profile=prof,
                exec_dir=sb,
                target_sha="v4sha111",
                run_id="r_vis",
                store=store,
                router=local_router,
                min_tier=Tier.T0_LOCAL,
                max_tier=Tier.T3_PUBLIC,
            )
        )
        assert vis_out.status == "ok"
        assert vis_out.summary["routes_analyzed"] == 1
        assert vis_out.summary["effective_max_tier"] == "T1_TRUSTED_HOST"
        assert len(vis_out.findings) == 1
        f = vis_out.findings[0]
        assert f.status == "unconfirmed"
        assert f.category == "ui_defect"
        assert f.rule_id == "ui_vision_defect"
        assert f.symbol == ".cta-btn"
        assert local_router.receipts[0].tier == Tier.T0_LOCAL


def test_sarif_export_roundtrip_and_baseline_wont_fix_ci_gate(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = tmp_path / "gate_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)

    f_code = Finding(
        fingerprint=make_fingerprint("static_lint", "E999", "src/app.py", "x"),
        probe="static_lint",
        category="bug",
        severity="high",
        title="Code bug",
        path="src/app.py",
        line_start=1,
        line_end=1,
        rule_id="E999",
        evidence=[Evidence(kind="code_location", detail="src/app.py:1")],
        status="proven",
        sources=["static_lint"],
        target_sha="sha1",
    )
    f_ui = Finding(
        fingerprint=make_fingerprint("ui_smoke", "ui_rbac_bypass", "/admin", "admin"),
        probe="ui_smoke",
        category="security",
        severity="high",
        title="Anonymous access to protected route",
        path="/admin",
        rule_id="ui_rbac_bypass",
        evidence=[Evidence(kind="command_output", detail="HTTP 200 on /admin")],
        status="proven",
        sources=["ui_smoke"],
        target_sha="sha1",
    )
    f_vis = Finding(
        fingerprint=make_fingerprint("ui_vision", "ui_vision_defect", "/", ".cta-btn"),
        probe="ui_vision",
        category="ui_defect",
        severity="critical",
        title="Overlap",
        path="/",
        rule_id="ui_vision_defect",
        evidence=[Evidence(kind="model_opinion", detail="overlap", endpoint_id="local_vlm")],
        status="unconfirmed",
        sources=["model:local_vlm"],
        target_sha="sha1",
    )

    outcomes = [
        ProbeOutcome(probe="static_lint", status="ok", findings=[f_code]),
        ProbeOutcome(probe="ui_smoke", status="ok", findings=[f_ui]),
        ProbeOutcome(probe="ui_vision", status="ok", findings=[f_vis]),
    ]

    with FindingsStore("gate_proj") as store:
        store.start_run(RunRecord(run_id="r1", target="gate_proj", target_sha="sha1"))
        store.upsert_finding(f_code, "r1")
        store.upsert_finding(f_ui, "r1")
        store.upsert_finding(f_vis, "r1")

        # Unconfirmed finding alone must NOT trip the gate even with critical severity.
        assert compute_ci_gate_exit_code([f_vis], store, fail_on="low") == 0
        # Proven high finding MUST trip fail_on="high".
        assert compute_ci_gate_exit_code([f_code, f_ui], store, fail_on="high") == 1

        # Marking all proven high findings as wont_fix exempts the CI gate and annotates SARIF suppressions.
        store.set_lifecycle(f_code.fingerprint, "wont_fix", "r1", "accepted")
        store.set_lifecycle(f_ui.fingerprint, "wont_fix", "r1", "accepted")
        assert compute_ci_gate_exit_code([f_code, f_ui, f_vis], store, fail_on="high") == 0

        sarif_path = tmp_path / "out" / "results.sarif"
        write_sarif_report(sarif_path, outcomes, store=store)
        doc = build_sarif_log(outcomes, store=store)
        assert doc["version"] == "2.1.0"
        assert "suppressions" in doc["runs"][0]["results"][0]
        assert "suppressions" in doc["runs"][0]["results"][1]

        parsed = parse_sarif(sarif_path.read_text(encoding="utf-8"), repo)
        assert len(parsed) == 3
        assert {d.rule_id for d in parsed} == {"E999", "ui_rbac_bypass", "ui_vision_defect"}
        assert {d.path for d in parsed} == {"src/app.py", "admin", "ui/root"}

    # CLI integration: testagent init + run --probes guardrails --sarif --fail-on high.
    rc_init = cli.main(["init", "--target", "sarif_cli_proj", "--repo", str(repo)])
    assert rc_init == 0
    cli_sarif = tmp_path / "cli.sarif"
    rc_run = cli.main(
        [
            "run",
            "--target",
            "sarif_cli_proj",
            "--probes",
            "guardrails",
            "--sarif",
            str(cli_sarif),
            "--fail-on",
            "high",
        ]
    )
    capsys.readouterr()
    assert cli_sarif.is_file()
    cli_parsed = parse_sarif(cli_sarif.read_text(encoding="utf-8"), repo)
    assert len(cli_parsed) == len(json.loads(cli_sarif.read_text(encoding="utf-8"))["runs"][0]["results"])
    assert rc_run in (0, 1)
    assert get_target_dir("sarif_cli_proj").exists()
