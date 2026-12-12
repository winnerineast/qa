"""Windows Task Scheduler (`schtasks`) command builder for scheduled TestAgent runs."""

from __future__ import annotations

import sys


def render_schtasks_command(
    target: str,
    *,
    probes: str = "test_suite,static_lint,guardrails",
    schedule: str = "DAILY",
    start_time: str = "02:00",
    python_exe: str | None = None,
) -> list[str]:
    """Return Windows `schtasks /Create` argv (does not register or run automatically)."""
    exe = python_exe or sys.executable
    task_name = f"TestAgent_{target}"
    tr_cmd = f'"{exe}" -m testagent.cli run --target {target} --probes {probes}'
    return [
        "schtasks",
        "/Create",
        "/TN",
        task_name,
        "/TR",
        tr_cmd,
        "/SC",
        schedule.upper(),
        "/ST",
        start_time,
        "/F",
    ]
