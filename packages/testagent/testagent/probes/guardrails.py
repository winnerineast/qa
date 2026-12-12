"""Target-defined guardrails and UI/UX sanity check probe."""

from __future__ import annotations

from testagent.contracts import Evidence, Finding, Repro
from testagent.probes.base import ProbeContext, ProbeOutcome, make_fingerprint
from testagent.sandbox.runner import run


class GuardrailsProbe:
    """Executes profile `commands.guardrails` and `commands.ui_check` inside ExecSandbox."""

    name = "guardrails"

    def run(self, ctx: ProbeContext) -> ProbeOutcome:
        steps: list[tuple[str, list[str]]] = []
        if ctx.profile.commands.guardrails:
            steps.append(("guardrails", list(ctx.profile.commands.guardrails)))
        if ctx.profile.commands.ui_check:
            steps.append(("ui_check", list(ctx.profile.commands.ui_check)))

        if not steps:
            return ProbeOutcome(
                probe=self.name,
                status="skipped_by_policy",
                findings=[],
                summary={"reason": "no_guardrail_commands_configured"},
            )

        findings: list[Finding] = []
        step_results: dict[str, dict[str, object]] = {}
        total_dur = 0.0

        for step_name, cmd in steps:
            try:
                res = run(cmd, cwd=ctx.exec_dir, profile=ctx.profile, timeout_s=600.0)
            except FileNotFoundError as exc:
                return ProbeOutcome(
                    probe=self.name,
                    status="tool_unavailable",
                    findings=[],
                    summary={
                        "reason": f"executable_not_found:{cmd[0] if cmd else ''}",
                        "step": step_name,
                        "detail": str(exc),
                    },
                )
            total_dur += res.duration_s
            passed = res.exit_code == 0 and not res.timed_out
            step_results[step_name] = {
                "exit_code": res.exit_code,
                "timed_out": res.timed_out,
                "duration_s": res.duration_s,
                "ok": passed,
            }
            if not passed:
                tail = f"{res.stdout_tail}\n{res.stderr_tail}".strip()[-2048:]
                findings.append(
                    Finding(
                        fingerprint=make_fingerprint(self.name, step_name, None, None),
                        probe=self.name,
                        category="rule_violation",
                        severity="high",
                        title=f"Target check '{step_name}' failed (exit={res.exit_code})",
                        rule_id=step_name,
                        evidence=[
                            Evidence(
                                kind="command_output",
                                detail=tail or f"exit_code={res.exit_code}",
                                command=cmd,
                                exit_code=res.exit_code,
                            )
                        ],
                        repro=Repro(command=cmd),
                        status="proven",
                        sources=[self.name, step_name],
                        target_sha=ctx.target_sha,
                    )
                )

        return ProbeOutcome(
            probe=self.name,
            status="ok",
            findings=findings,
            summary={"steps": step_results, "duration_s": round(total_dur, 3)},
        )
