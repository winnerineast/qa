"""Feature-Map-driven real-user UI/UX simulation probe (`ui_user_sim`) with deterministic replay."""

from __future__ import annotations

import difflib
from pathlib import Path
import sys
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
    Repro,
    UiPersonaConfig,
)
from testagent.jsonparse import parse_json_with_diagnostic
from testagent.paths import get_target_dir
from testagent.probes.base import ProbeContext, ProbeOutcome, make_fingerprint
from testagent.sandbox.runner import run
from testagent.ui.browser import BrowserSession, check_playwright_available
from testagent.ui.feature_map import load_feature_map, shortest_precondition_path
from testagent.ui.replay import (
    UiActionStep,
    build_ui_subprocess_env,
    compile_playwright_repro_script,
    execute_action_step,
    replay_feature_map_path,
)
from testagent.ui.server import SandboxAppServer
from testagent.ui.snapshot import capture_aria_snapshot
from testagent.ui.test_data import SyntheticTestDataFactory

_DEFAULT_PERSONAS: tuple[UiPersonaConfig, ...] = (
    UiPersonaConfig(
        id="first_time_user",
        role="first-time visitor",
        goal="Complete the primary user workflow from entry route using valid synthetic test data and verify expected confirmation.",
        start_route="/",
        max_steps=8,
    ),
    UiPersonaConfig(
        id="keyboard_only_user",
        role="keyboard-only user",
        goal="Navigate primary interactive controls using Tab/Enter/Escape and verify dialogs or forms remain usable.",
        start_route="/",
        max_steps=6,
    ),
    UiPersonaConfig(
        id="adversarial_edge_user",
        role="edge-case tester",
        goal="Exercise cancel/back paths, empty or invalid submissions, and edge states to uncover unhandled errors.",
        start_route="/",
        max_steps=6,
    ),
)

_REPRO_BAD_MARKERS = ("SyntaxError", "IndentationError", "ERROR collecting", "INTERNALERROR")


def _unified_new_file_patch(relpath: str, content: str) -> str:
    return "".join(
        difflib.unified_diff([], content.splitlines(keepends=True), fromfile="/dev/null", tofile=f"b/{relpath}", n=0)
    )


class UiUserSimProbe:
    """Executes persona-driven UI/UX exploration guided by FeatureMap and proves defects via replay."""

    name = "ui_user_sim"

    def run(self, ctx: ProbeContext) -> ProbeOutcome:
        ui_cfg = ctx.profile.ui
        if not ui_cfg.start_cmd and not ui_cfg.base_url:
            return ProbeOutcome(
                probe=self.name,
                status="skipped_by_policy",
                findings=[],
                summary={"reason": "no_ui_server_configured"},
            )

        if ctx.router is None:
            return ProbeOutcome(
                probe=self.name,
                status="skipped_by_policy",
                findings=[],
                summary={"reason": "no_router_configured"},
            )

        role = (
            "explore"
            if ctx.router.candidates("explore", min_tier=ctx.min_tier, max_tier=ctx.max_tier)
            else "author"
        )
        if not ctx.router.candidates(role, min_tier=ctx.min_tier, max_tier=ctx.max_tier):
            return ProbeOutcome(
                probe=self.name,
                status="skipped_by_policy",
                findings=[],
                summary={"reason": "no_ui_sim_endpoint_within_tier"},
            )

        ok, reason = check_playwright_available()
        if not ok:
            return ProbeOutcome(
                probe=self.name,
                status="tool_unavailable",
                findings=[],
                summary={"reason": reason},
            )

        personas = list(ui_cfg.personas) if ui_cfg.personas else list(_DEFAULT_PERSONAS[: max(1, min(3, ctx.max_files))])
        fmap = load_feature_map(ctx.profile.name)
        ui_run_dir = get_target_dir(ctx.profile.name) / "runs" / ctx.run_id / "ui"
        ui_run_dir.mkdir(parents=True, exist_ok=True)
        data_factory = SyntheticTestDataFactory(fixture_dir=ui_run_dir / "fixtures")

        findings: list[Finding] = []
        refuted = 0
        invalid_repro = 0
        steps_executed = 0
        personas_run = 0
        errors: list[str] = []
        repro_idx = 0

        preconditions_executed = 0

        with SandboxAppServer(ctx.profile, ctx.exec_dir) as base_url:
            with BrowserSession(
                base_url,
                allow_non_loopback=ui_cfg.allow_non_loopback,
                ignore_console_patterns=ui_cfg.ignore_console_patterns,
            ) as session:
                for persona in personas:
                    personas_run += 1
                    start_route = persona.start_route if persona.start_route.startswith("/") else f"/{persona.start_route}"
                    repro_start_route = start_route
                    precondition_hint = ""
                    precond_edges = []
                    if fmap is not None and fmap.states:
                        entry_state = fmap.states[0]
                        deep_targets = [s for s in fmap.states if s.route == start_route and s.id != entry_state.id]
                        if deep_targets:
                            sp = shortest_precondition_path(fmap, entry_state.id, deep_targets[0].id)
                            if sp:
                                precond_edges = sp
                                precondition_hint = " -> ".join(f"{e.trigger} ({e.to_state})" for e in sp)

                    recorded_steps: list[UiActionStep] = []
                    precond_step_count = 0
                    with session.open_page(ui_cfg.viewports[0] if ui_cfg.viewports else None) as mp:
                        if precond_edges and fmap is not None and fmap.states:
                            entry_route = fmap.states[0].route if fmap.states[0].route.startswith("/") else f"/{fmap.states[0].route}"
                            repro_start_route = entry_route
                            mp.page.goto(f"{base_url}{entry_route}", wait_until="domcontentloaded", timeout=int(ui_cfg.navigation_timeout_ms))
                            pre_steps = replay_feature_map_path(mp.page, precond_edges, base_url=base_url, data_factory=data_factory)
                            recorded_steps.extend(pre_steps)
                            precond_step_count = len(pre_steps)
                            preconditions_executed += precond_step_count
                            mp.telemetry.page_errors.clear()
                            mp.telemetry.console_errors.clear()
                            mp.telemetry.network_failures.clear()
                        else:
                            mp.page.goto(f"{base_url}{start_route}", wait_until="domcontentloaded", timeout=int(ui_cfg.navigation_timeout_ms))

                        for step_no in range(1, persona.max_steps + 1):
                            snap = capture_aria_snapshot(mp.page)
                            synth_hints = ""
                            if snap.form_fields:
                                pos_data = data_factory.build_form_payload(snap.form_fields, outcome_kind="happy_path")
                                neg_data = data_factory.build_form_payload(snap.form_fields, outcome_kind="validation_error")
                                synth_hints = (
                                    f"\nSynthetic Test Data (happy_path): {pos_data}"
                                    f"\nSynthetic Test Data (validation_error): {neg_data}"
                                )

                            aria_text = snap.render_for_model(max_chars=3500)
                            history_tail = ", ".join(f"{s.action}({s.ref or s.assertion_text or s.value})" for s in recorded_steps[-5:])
                            prompt = (
                                f"Persona: {persona.id} ({persona.role})\n"
                                f"Goal: {persona.goal}\n"
                                f"Step: {step_no}/{persona.max_steps}\n"
                                f"Preconditions: {precondition_hint or 'none'}\n"
                                f"Recent steps: {history_tail or 'none'}\n"
                                f"Telemetry: page_errors={len(mp.telemetry.page_errors)}, "
                                f"console_errors={len(mp.telemetry.console_errors)}, "
                                f"network_failures={len(mp.telemetry.network_failures)}"
                                f"{synth_hints}\n\n"
                                f"{aria_text}\n\n"
                                "Choose ONE next action or report_issue/finish.\n"
                                'Respond strictly with JSON: {"action": "click|dblclick|fill|type|press|select_option|check|hover|scroll|go_back|reload|assert_visible|report_issue|finish", '
                                '"ref": "e1", "value": "", "key": "", "assertion_text": "", '
                                '"expected_text": "", "forbidden_text": "", "title": "", "explanation": ""}'
                            )
                            task = ModelTask(
                                role=role,
                                system="You simulate a human web user and output JSON actions only.",
                                prompt=prompt,
                                prompt_kind="ui_dom_tree",
                                json_schema={"type": "object"},
                                min_tier=ctx.min_tier,
                            )
                            try:
                                res = ctx.router.invoke(task, max_tier=ctx.max_tier)
                            except (PolicySkip, EgressDenied, AuditBlocked, BudgetExceeded, ModelGatewayError) as exc:
                                errors.append(f"{persona.id}:{type(exc).__name__}")
                                break

                            parsed, diag = parse_json_with_diagnostic(res.text, required_keys=("action",))
                            if not diag.ok or parsed is None:
                                invalid_repro += 1
                                break

                            if ctx.rehydrator is not None:
                                clean_parsed: dict[str, Any] = {}
                                re_failed = False
                                for k, v in parsed.items():
                                    if isinstance(v, str) and v:
                                        rr = ctx.rehydrator.text(v)
                                        if rr.unresolved_tokens:
                                            re_failed = True
                                            break
                                        clean_parsed[k] = rr.text
                                    else:
                                        clean_parsed[k] = v
                                if re_failed:
                                    invalid_repro += 1
                                    break
                                parsed = clean_parsed

                            act = str(parsed.get("action") or "").strip()
                            if act == "finish":
                                break

                            if act == "report_issue":
                                repro_idx += 1
                                expected_txt = str(parsed.get("expected_text") or parsed.get("assertion_text") or "").strip() or None
                                forbidden_txt = str(parsed.get("forbidden_text") or "").strip() or None
                                issue_title = str(parsed.get("title") or "UI workflow defect").strip()
                                explanation = str(parsed.get("explanation") or "Observed during user simulation").strip()

                                repro_script = compile_playwright_repro_script(
                                    recorded_steps,
                                    start_route=repro_start_route,
                                    expected_text=expected_txt,
                                    forbidden_text=forbidden_txt,
                                    fail_on_console_error=True,
                                    allow_non_loopback=ui_cfg.allow_non_loopback,
                                    precondition_step_count=precond_step_count,
                                )
                                repro_rel = f"tests/_testagent_ui_repro_{repro_idx}.py"
                                repro_path = ctx.exec_dir / repro_rel
                                repro_path.parent.mkdir(parents=True, exist_ok=True)
                                cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", repro_rel]
                                try:
                                    repro_path.write_text(repro_script, encoding="utf-8")
                                    exec_res = run(
                                        cmd,
                                        cwd=ctx.exec_dir,
                                        profile=ctx.profile,
                                        timeout_s=90.0,
                                        extra_env=build_ui_subprocess_env(base_url),
                                    )
                                finally:
                                    if repro_path.exists():
                                        repro_path.unlink()

                                combined = f"{exec_res.stdout_tail}\n{exec_res.stderr_tail}"
                                if exec_res.timed_out or any(m in combined for m in _REPRO_BAD_MARKERS):
                                    invalid_repro += 1
                                    break
                                if exec_res.exit_code == 0:
                                    refuted += 1
                                    break
                                if exec_res.exit_code != 1:
                                    invalid_repro += 1
                                    break

                                # Capture local failure trace & screenshot inside isolated context
                                trace_path = ui_run_dir / f"repro_trace_{repro_idx}.zip"
                                with session.open_page(
                                    ui_cfg.viewports[0] if ui_cfg.viewports else None, trace_path=trace_path
                                ) as mp_trace:
                                    try:
                                        mp_trace.page.goto(f"{base_url}{repro_start_route}", wait_until="domcontentloaded", timeout=8000)
                                        for rstep in recorded_steps:
                                            execute_action_step(mp_trace.page, rstep)
                                        mp_trace.page.screenshot(
                                            path=str(ui_run_dir / f"repro_fail_{repro_idx}.png"),
                                            type="png",
                                        )
                                    except Exception:
                                        pass

                                findings.append(
                                    Finding(
                                        fingerprint=make_fingerprint(
                                            self.name, f"ui_sim_{persona.id}", start_route, issue_title
                                        ),
                                        probe=self.name,
                                        category="ui_defect",
                                        severity="high",
                                        title=f"[{persona.id}] {issue_title}",
                                        path=start_route,
                                        rule_id=f"ui_sim_{persona.id}",
                                        evidence=[
                                            Evidence(
                                                kind="repro_test",
                                                detail=f"{explanation}\n{combined.strip()[-800:]}".strip(),
                                                command=cmd,
                                                exit_code=exec_res.exit_code,
                                                endpoint_id=res.endpoint_id,
                                            )
                                        ],
                                        repro=Repro(
                                            command=cmd,
                                            test_patch=_unified_new_file_patch(repro_rel, repro_script),
                                            requires_ui_server=True,
                                            ui_trace_path=str(trace_path),
                                        ),
                                        status="proven",
                                        sources=[self.name, res.endpoint_id],
                                        target_sha=ctx.target_sha,
                                    )
                                )
                                break

                            try:
                                raw_step = UiActionStep(
                                    action=act,  # type: ignore[arg-type]
                                    ref=parsed.get("ref"),
                                    selector=parsed.get("selector"),
                                    value=str(parsed.get("value") or ""),
                                    key=str(parsed.get("key") or ""),
                                    assertion_text=str(parsed.get("assertion_text") or ""),
                                    note=str(parsed.get("explanation") or ""),
                                )
                                exec_step = execute_action_step(mp.page, raw_step, snap)
                                recorded_steps.append(exec_step)
                                steps_executed += 1
                            except Exception as exc:
                                errors.append(f"{persona.id}:step_{step_no}:{type(exc).__name__}")
                                break

        return ProbeOutcome(
            probe=self.name,
            status="ok",
            findings=findings,
            summary={
                "personas_run": personas_run,
                "steps_executed": steps_executed,
                "preconditions_executed": preconditions_executed,
                "proven": len(findings),
                "refuted": refuted,
                "invalid_repro": invalid_repro,
                "errors": errors,
            },
        )
