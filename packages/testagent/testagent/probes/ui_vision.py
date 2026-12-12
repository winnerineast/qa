"""Multimodal T0_LOCAL/T1 visual UI review probe with strict tier ceiling."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from testagent.contracts import (
    AuditBlocked,
    BudgetExceeded,
    EgressDenied,
    Evidence,
    Finding,
    ModelGatewayError,
    ModelTask,
    PolicySkip,
    Severity,
    Tier,
    UiVisionRubric,
)
from testagent.jsonparse import parse_json_with_diagnostic
from testagent.paths import get_target_dir
from testagent.probes.base import ProbeContext, ProbeOutcome, make_fingerprint
from testagent.ui import (
    BrowserSession,
    SandboxAppServer,
    UiToolUnavailable,
    capture_aria_snapshot,
    check_playwright_available,
)

_MAX_VISION_TIER = Tier.T1_TRUSTED_HOST
_VALID_SEVERITIES: set[str] = {"critical", "high", "medium", "low"}


def _normalize_severity(raw: Any) -> Severity:
    val = str(raw or "medium").strip().lower()
    if val in _VALID_SEVERITIES:
        return val  # type: ignore[return-value]
    return "medium"


_CRAFT_SMELL_CRITERIA = (
    "Evaluate UI craft and check for these 8 LLM UI smells:\n"
    "1. Monospace/numbered eyebrow labels above headings (e.g., '01 // OVERVIEW - ACTIVE').\n"
    "2. Internal architecture or prompt-context leakage in copy (e.g., 'Built with React Hooks', '100% browser-local').\n"
    "3. Decorative pulsing dots or static 'LIVE'/'VERIFIED'/'ONLINE' badges without real live data.\n"
    "4. Default purple/indigo gradients paired with heavy blur/glassmorphism or neon glow.\n"
    "5. Colored top-border 'fingernail' accent bars or nested/cookie-cutter card grids.\n"
    "6. Emoji used as UI icons inside buttons, tabs, or headings.\n"
    "7. Empty startup/AI hype slogans (e.g., 'Unleash the power of', 'Supercharge your workflow').\n"
    "8. Warm-paper + serif heading + terracotta accent template overcorrection mismatched to the domain."
)

_LAYOUT_DEFECT_CRITERIA = (
    "List concrete visual or UX defects (clipped text, overlapping elements, broken alignment, "
    "unreadable contrast, missing primary action)."
)


def _build_vision_prompt(route: str, aria_text: str, rubric: UiVisionRubric) -> str:
    if rubric == "defects":
        criteria = _LAYOUT_DEFECT_CRITERIA
        schema_hint = (
            'Respond strictly with JSON: {"defects": [{"title": "...", "detail": "...", '
            '"severity": "low|medium|high|critical", "selector": "..."}]}'
        )
    else:
        if rubric == "craft":
            criteria = _CRAFT_SMELL_CRITERIA
        else:
            criteria = f"{_LAYOUT_DEFECT_CRITERIA}\n\n{_CRAFT_SMELL_CRITERIA}"
        schema_hint = (
            'Respond strictly with JSON: {"defects": [{"title": "...", "detail": "...", '
            '"severity": "low|medium|high|critical", "selector": "...", '
            '"kind": "layout_defect|ui_smell", "remediation": "..."}]}'
        )
    return (
        f"Route: {route}\n"
        f"Inspect the attached desktop screenshot together with this ARIA context:\n"
        f"{aria_text}\n\n"
        f"{criteria}\n"
        f"{schema_hint}"
    )


class UiVisionProbe:
    """Inspect rendered UI screenshots using a local/trusted vision model (tier <= T1)."""

    name = "ui_vision"

    def run(self, ctx: ProbeContext) -> ProbeOutcome:
        ui_cfg = ctx.profile.ui
        if not ui_cfg.start_cmd and not ui_cfg.base_url:
            return ProbeOutcome(
                probe=self.name,
                status="skipped_by_policy",
                summary={"reason": "ui_disabled_or_unconfigured"},
            )
        if ctx.router is None:
            return ProbeOutcome(
                probe=self.name,
                status="skipped_by_policy",
                summary={"reason": "no_router"},
            )

        # Strict multimodal egress ceiling: screenshots may never leave T0/T1.
        effective_max_tier = Tier(min(int(ctx.max_tier), int(_MAX_VISION_TIER)))
        if ctx.min_tier > effective_max_tier:
            return ProbeOutcome(
                probe=self.name,
                status="skipped_by_policy",
                summary={
                    "reason": "min_tier_exceeds_vision_ceiling",
                    "effective_max_tier": effective_max_tier.name,
                },
            )

        candidates = ctx.router.candidates(
            "review",
            min_tier=ctx.min_tier,
            max_tier=effective_max_tier,
        )
        if not candidates:
            return ProbeOutcome(
                probe=self.name,
                status="skipped_by_policy",
                summary={
                    "reason": "no_local_or_t1_vision_endpoint",
                    "effective_max_tier": effective_max_tier.name,
                },
            )

        pw_ok, pw_reason = check_playwright_available()
        if not pw_ok:
            return ProbeOutcome(
                probe=self.name,
                status="tool_unavailable",
                summary={"reason": pw_reason},
            )

        routes = list(ui_cfg.routes or ["/"])[:4]
        desktop_vp = next((vp for vp in ui_cfg.viewports if vp.width >= 900), None)
        if desktop_vp is None and ui_cfg.viewports:
            desktop_vp = ui_cfg.viewports[0]

        artifacts_dir = get_target_dir(ctx.profile.name) / "runs" / ctx.run_id / "ui"
        artifacts_dir.mkdir(parents=True, exist_ok=True)

        findings: list[Finding] = []
        screenshots: list[str] = []
        routes_analyzed = 0
        routes_skipped_egress = 0
        model_errors: list[str] = []
        nav_timeout = int(ui_cfg.navigation_timeout_ms)

        try:
            with SandboxAppServer(ctx.profile, ctx.exec_dir) as base_url:
                with BrowserSession(
                    base_url,
                    allow_non_loopback=ui_cfg.allow_non_loopback,
                    ignore_console_patterns=ui_cfg.ignore_console_patterns,
                ) as session:
                    with session.open_page(viewport=desktop_vp) as mp:
                        for idx, route in enumerate(routes):
                            rel_route = route if route.startswith("/") else f"/{route}"
                            target_url = f"{base_url.rstrip('/')}{rel_route}"
                            try:
                                mp.page.goto(target_url, wait_until="domcontentloaded", timeout=nav_timeout)
                                try:
                                    mp.page.wait_for_load_state("networkidle", timeout=min(nav_timeout, 2500))
                                except Exception:
                                    pass
                            except Exception as exc:
                                model_errors.append(f"nav:{route}:{type(exc).__name__}")
                                continue

                            png_path = artifacts_dir / f"vision_{idx}.png"
                            mp.page.screenshot(path=str(png_path), full_page=True)
                            screenshots.append(str(png_path))

                            aria_text = capture_aria_snapshot(mp.page).render_for_model(max_chars=2500)
                            prompt = _build_vision_prompt(route, aria_text, ui_cfg.vision_rubric)
                            task = ModelTask(
                                role="review",
                                system="You are a careful UI/UX visual reviewer. Output JSON only.",
                                prompt=prompt,
                                payload_images=[str(png_path)],
                                prompt_kind="ui_dom_tree",
                                json_schema={"type": "object"},
                                min_tier=ctx.min_tier,
                            )
                            try:
                                res = ctx.router.invoke(task, max_tier=effective_max_tier)
                            except (PolicySkip, EgressDenied, AuditBlocked):
                                routes_skipped_egress += 1
                                continue
                            except (BudgetExceeded, ModelGatewayError) as exc:
                                model_errors.append(f"model:{route}:{type(exc).__name__}")
                                continue

                            routes_analyzed += 1
                            parsed, diag = parse_json_with_diagnostic(res.text, required_keys=("defects",))
                            if not diag.ok or parsed is None:
                                model_errors.append(f"json:{route}:{diag.failure_kind or 'parse_failed'}")
                                continue

                            raw_defects = parsed.get("defects")
                            if not isinstance(raw_defects, list):
                                continue
                            for item in raw_defects:
                                if not isinstance(item, dict):
                                    continue
                                title = str(item.get("title") or "").strip()
                                detail = str(item.get("detail") or title).strip()
                                selector = str(item.get("selector") or "").strip()
                                remediation = str(item.get("remediation") or "").strip()
                                kind = str(item.get("kind") or "").strip().lower()
                                rule_id = "ui_vision_smell" if kind == "ui_smell" else "ui_vision_defect"
                                sev = _normalize_severity(item.get("severity"))
                                if ctx.rehydrator is not None:
                                    if title:
                                        title = ctx.rehydrator.text(title).text
                                    if detail:
                                        detail = ctx.rehydrator.text(detail).text
                                    if selector:
                                        selector = ctx.rehydrator.text(selector).text
                                    if remediation:
                                        remediation = ctx.rehydrator.text(remediation).text
                                if not title:
                                    continue
                                ev_detail = f"{detail} | screenshot={png_path}"
                                if remediation:
                                    ev_detail = f"{ev_detail} | fix={remediation}"
                                fp = make_fingerprint(
                                    self.name,
                                    rule_id,
                                    route,
                                    f"{selector}:{title[:40]}",
                                )
                                findings.append(
                                    Finding(
                                        fingerprint=fp,
                                        probe=self.name,
                                        category="ui_defect",
                                        severity=sev,
                                        title=title,
                                        path=route,
                                        symbol=selector or None,
                                        rule_id=rule_id,
                                        evidence=[
                                            Evidence(
                                                kind="model_opinion",
                                                detail=ev_detail,
                                                endpoint_id=res.endpoint_id,
                                            )
                                        ],
                                        repro=None,
                                        status="unconfirmed",
                                        sources=[f"model:{res.endpoint_id}", f"tier:{res.tier.name}"],
                                        target_sha=ctx.target_sha,
                                    )
                                )
        except UiToolUnavailable as exc:
            return ProbeOutcome(
                probe=self.name,
                status="tool_unavailable",
                summary={"reason": str(exc)},
            )

        if routes_analyzed == 0 and routes_skipped_egress > 0:
            return ProbeOutcome(
                probe=self.name,
                status="skipped_by_policy",
                summary={
                    "reason": "ui_screenshot_egress_denied",
                    "routes_skipped": routes_skipped_egress,
                    "effective_max_tier": effective_max_tier.name,
                },
            )

        return ProbeOutcome(
            probe=self.name,
            status="ok",
            findings=findings,
            summary={
                "routes_analyzed": routes_analyzed,
                "routes_skipped_egress": routes_skipped_egress,
                "screenshots": screenshots,
                "effective_max_tier": effective_max_tier.name,
                "vision_rubric": ui_cfg.vision_rubric,
                "errors": model_errors,
            },
        )
