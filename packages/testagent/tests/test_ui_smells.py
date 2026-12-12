"""Offline tests for deterministic LLM UI smell detection and UiVisionProbe craft rubric."""

from __future__ import annotations

import json
from pathlib import Path
import sys

import pytest

from testagent.contracts import (
    BudgetConfig,
    CommandsConfig,
    ModelEndpoint,
    ModelResult,
    ModelTask,
    TargetProfile,
    Tier,
    UiConfig,
    UiViewportConfig,
)
from testagent.gateway.budget import BudgetTracker
from testagent.gateway.router import PassThroughGuard, TieredRouter
from testagent.probes import ProbeContext, UiSmokeProbe, UiVisionProbe
from testagent.probes.ui_vision import _build_vision_prompt
from testagent.store import FindingsStore
from testagent.ui import check_playwright_available, evaluate_ui_smell_audit

_SMELL_TEST_SERVER_PY = '''
import http.server
import sys

SLOPPY_HTML = """<!doctype html>
<html>
<head>
  <title>Sloppy AI Landing</title>
  <style>
    @keyframes pulse { 0%, 100% { opacity: 1; } 50% { opacity: 0.4; } }
    body { margin: 0; font-family: system-ui, sans-serif; background: #0f172a; color: #f8fafc; }
    .hero {
      background: linear-gradient(135deg, rgb(126, 34, 206), rgb(79, 70, 229));
      backdrop-filter: blur(12px);
      box-shadow: 0 0 24px rgba(139, 92, 246, 0.7);
      padding: 24px;
    }
    .eyebrow { font-family: monospace; font-size: 12px; text-transform: uppercase; }
    .animate-pulse { animation: pulse 1.5s infinite; display: inline-block; padding: 4px 10px; }
    .outer-card {
      border-radius: 12px;
      border: 1px solid #cbd5e1;
      padding: 16px;
      margin: 12px;
      width: 320px;
    }
    .nail-card {
      border-radius: 10px;
      border: 1px solid #cbd5e1;
      border-top: 4px solid #8b5cf6;
      padding: 12px;
      margin: 8px 0;
      width: 240px;
    }
  </style>
</head>
<body>
  <section class="hero">
    <div class="eyebrow">01 // OVERVIEW - ACTIVE</div>
    <span class="animate-pulse">LIVE</span>
    <h1>\U0001f680 Next-Generation AI-Powered Workspace</h1>
    <p>Unleash the power of our 100% browser-local workflow, built with React Hooks.</p>
    <button type="button">\u2728 Launch Now</button>
  </section>
  <div class="outer-card">
    <div class="nail-card">Card One</div>
    <div class="nail-card">Card Two</div>
  </div>
  <div class="outer-card">
    <div class="nail-card">Card Three</div>
  </div>
</body>
</html>"""

WARM_HTML = """<!doctype html>
<html>
<head>
  <title>Warm Paper Template</title>
  <style>
    body { margin: 0; padding: 24px; background: rgb(247, 241, 229); color: #1f2937; }
    h1 { font-family: Georgia, serif; }
    .cta { background: rgb(196, 92, 62); color: #ffffff; border: none; padding: 10px 16px; border-radius: 6px; }
  </style>
</head>
<body>
  <h1>Editorial Console</h1>
  <button class="cta" type="button">Continue</button>
</body>
</html>"""

CLEAN_HTML = """<!doctype html>
<html>
<head>
  <title>Clean Dashboard</title>
  <style>
    body { margin: 0; padding: 24px; background: #ffffff; color: #111827; font-family: system-ui, sans-serif; }
    .panel { border: 1px solid #e5e7eb; padding: 16px; max-width: 420px; }
    button { background: #111827; color: #ffffff; border: none; padding: 8px 14px; }
  </style>
</head>
<body>
  <main class="panel">
    <h1>Inventory Summary</h1>
    <p>Track active warehouse shipments and reorder points.</p>
    <button type="button">Create Order</button>
  </main>
</body>
</html>"""

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass
    def do_GET(self):
        if self.path == "/warm":
            body = WARM_HTML
        elif self.path == "/clean":
            body = CLEAN_HTML
        else:
            body = SLOPPY_HTML
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))

http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
'''


def test_evaluate_ui_smell_audit_all_eight_rules_and_clean_baseline() -> None:
    sloppy_payload = {
        "eyebrowLabels": ['span.eyebrow: "01 // OVERVIEW - ACTIVE"'],
        "contextLeakage": ['p: "Built with React Hooks and 100% browser-local"'],
        "fakeLiveBadges": ['span.animate-pulse: "LIVE"'],
        "gradientGlow": {
            "purpleGradientCount": 1,
            "backdropBlurCount": 1,
            "neonGlowCount": 1,
            "samples": ["gradient:section.hero", "blur:section.hero"],
        },
        "cardStacking": {
            "fingernailCards": ["div.card-a", "div.card-b"],
            "maxRepeatedCardGroup": 6,
            "nestedCardPairs": 2,
        },
        "emojiControls": ['h1: "\U0001f680 Hero"', 'button: "\u2728 Start"'],
        "hypeCopy": ['p: "Unleash the power of AI workflows"'],
        "warmPaperTemplate": {
            "detected": True,
            "bg": "rgb(247, 241, 229)",
            "headingFont": "Georgia, serif",
            "accent": "button.cta:rgb(196, 92, 62)",
        },
    }
    findings = evaluate_ui_smell_audit(sloppy_payload, route="/", viewport="desktop")
    rule_ids = {f.rule_id for f in findings}
    assert rule_ids == {
        "ui_smell_eyebrow_label",
        "ui_smell_context_leakage",
        "ui_smell_fake_live_badge",
        "ui_smell_purple_glow",
        "ui_smell_card_stacking",
        "ui_smell_emoji_icon",
        "ui_smell_hype_copy",
        "ui_smell_warm_paper_template",
    }

    clean_payload = {
        "eyebrowLabels": [],
        "contextLeakage": [],
        "fakeLiveBadges": [],
        "gradientGlow": {"purpleGradientCount": 0, "backdropBlurCount": 0, "neonGlowCount": 0, "samples": []},
        "cardStacking": {"fingernailCards": [], "maxRepeatedCardGroup": 2, "nestedCardPairs": 0},
        "emojiControls": ['button: "\U0001f680 Launch"'],  # single emoji below threshold=2
        "hypeCopy": [],
        "warmPaperTemplate": {"detected": False, "bg": "", "headingFont": "", "accent": ""},
    }
    assert evaluate_ui_smell_audit(clean_payload, route="/clean", viewport="desktop") == []


def test_vision_prompt_rubric_variants_and_config_defaults() -> None:
    cfg = UiConfig()
    assert cfg.check_ui_smells is True
    assert cfg.vision_rubric == "both"

    p_defects = _build_vision_prompt("/", "heading 'Home'", "defects")
    assert "clipped text" in p_defects
    assert "8 LLM UI smells" not in p_defects

    p_craft = _build_vision_prompt("/", "heading 'Home'", "craft")
    assert "8 LLM UI smells" in p_craft
    assert "clipped text" not in p_craft

    p_both = _build_vision_prompt("/", "heading 'Home'", "both")
    assert "clipped text" in p_both
    assert "8 LLM UI smells" in p_both


def test_ui_smoke_probe_detects_runtime_llm_ui_smells(tmp_path: Path) -> None:
    ok, reason = check_playwright_available()
    if not ok:
        pytest.skip(f"Playwright browser unavailable: {reason}")

    repo = tmp_path / "smell_repo"
    sb = tmp_path / "smell_sb"
    for d in (repo, sb):
        d.mkdir(parents=True, exist_ok=True)
        (d / "server.py").write_text(_SMELL_TEST_SERVER_PY, encoding="utf-8")

    prof = TargetProfile(
        name="v_ui_smells",
        repo=str(repo),
        commands=CommandsConfig(full_suite=["pytest", "-q"], targeted=["pytest", "-q"]),
        ui=UiConfig(
            start_cmd=[sys.executable, "server.py", "{port}"],
            ready_url="/clean",
            routes=["/", "/warm", "/clean"],
            viewports=[UiViewportConfig(name="desktop", width=1280, height=720)],
        ),
    )

    with FindingsStore("v_ui_smells") as store:
        out = UiSmokeProbe().run(
            ProbeContext(profile=prof, exec_dir=sb, target_sha="smellsha1", run_id="r_smell_1", store=store)
        )
        assert out.status == "ok"
        assert out.summary["ui_smells_found"] >= 8

        root_rules = {f.rule_id for f in out.findings if f.path == "/" and f.rule_id and f.rule_id.startswith("ui_smell_")}
        assert {
            "ui_smell_eyebrow_label",
            "ui_smell_context_leakage",
            "ui_smell_fake_live_badge",
            "ui_smell_purple_glow",
            "ui_smell_card_stacking",
            "ui_smell_emoji_icon",
            "ui_smell_hype_copy",
        }.issubset(root_rules)

        warm_rules = {f.rule_id for f in out.findings if f.path == "/warm" and f.rule_id and f.rule_id.startswith("ui_smell_")}
        assert "ui_smell_warm_paper_template" in warm_rules

        clean_rules = [f.rule_id for f in out.findings if f.path == "/clean" and f.rule_id and f.rule_id.startswith("ui_smell_")]
        assert clean_rules == []

        prof_disabled = prof.model_copy(update={"ui": prof.ui.model_copy(update={"check_ui_smells": False})})
        out_off = UiSmokeProbe().run(
            ProbeContext(profile=prof_disabled, exec_dir=sb, target_sha="smellsha2", run_id="r_smell_off", store=store)
        )
        assert out_off.status == "ok"
        assert out_off.summary["ui_smells_found"] == 0
        assert not [f for f in out_off.findings if f.rule_id and f.rule_id.startswith("ui_smell_")]


class _CapturingCraftVisionDriver:
    def __init__(self) -> None:
        self.prompts: list[str] = []

    def invoke(self, endpoint: ModelEndpoint, task: ModelTask, api_key: str | None = None) -> ModelResult:
        self.prompts.append(task.prompt)
        return ModelResult(
            text=json.dumps(
                {
                    "defects": [
                        {
                            "title": "Monospace eyebrow prefix above hero title",
                            "detail": "Uses '01 // OVERVIEW - ACTIVE' label above heading",
                            "severity": "low",
                            "selector": ".eyebrow",
                            "kind": "ui_smell",
                            "remediation": "Replace with plain section heading",
                        },
                        {
                            "title": "Button label clipped on narrow box",
                            "detail": "Text truncated at right edge",
                            "severity": "medium",
                            "selector": "button",
                            "kind": "layout_defect",
                        },
                    ]
                }
            ),
            endpoint_id=endpoint.id,
            tier=endpoint.tier,
            model=endpoint.model,
            tokens_in=40,
            tokens_out=30,
        )


def test_ui_vision_probe_rubric_mapping(tmp_path: Path) -> None:
    ok, reason = check_playwright_available()
    if not ok:
        pytest.skip(f"Playwright browser unavailable: {reason}")

    repo = tmp_path / "vis_smell_repo"
    sb = tmp_path / "vis_smell_sb"
    for d in (repo, sb):
        d.mkdir(parents=True, exist_ok=True)
        (d / "server.py").write_text(_SMELL_TEST_SERVER_PY, encoding="utf-8")

    driver = _CapturingCraftVisionDriver()
    with FindingsStore("v_vision_craft") as store:
        router = TieredRouter(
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
            drivers={"ollama": driver},
            guard=PassThroughGuard(),
            budget=BudgetTracker(BudgetConfig()),
            store=store,
            run_id="r_vis_craft",
        )

        for rubric in ("both", "craft", "defects"):
            prof = TargetProfile(
                name="v_vision_craft",
                repo=str(repo),
                commands=CommandsConfig(full_suite=["pytest", "-q"], targeted=["pytest", "-q"]),
                ui=UiConfig(
                    start_cmd=[sys.executable, "server.py", "{port}"],
                    ready_url="/clean",
                    routes=["/"],
                    viewports=[UiViewportConfig(name="desktop", width=1280, height=720)],
                    vision_rubric=rubric,  # type: ignore[arg-type]
                ),
            )
            out = UiVisionProbe().run(
                ProbeContext(
                    profile=prof,
                    exec_dir=sb,
                    target_sha=f"vissha_{rubric}",
                    run_id=f"r_vis_{rubric}",
                    store=store,
                    router=router,
                    min_tier=Tier.T0_LOCAL,
                    max_tier=Tier.T1_TRUSTED_HOST,
                )
            )
            assert out.status == "ok"
            assert out.summary["vision_rubric"] == rubric
            rule_ids = {f.rule_id for f in out.findings}
            assert rule_ids == {"ui_vision_smell", "ui_vision_defect"}
            smell_f = next(f for f in out.findings if f.rule_id == "ui_vision_smell")
            assert "fix=Replace with plain section heading" in smell_f.evidence[0].detail

        assert "8 LLM UI smells" in driver.prompts[0]
        assert "8 LLM UI smells" in driver.prompts[1]
        assert "8 LLM UI smells" not in driver.prompts[2]
