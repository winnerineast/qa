"""Offline tests for v0.8 Y1 bugfixes: venv tool resolution, GuardrailsProbe safety, and UI seed filter."""

from __future__ import annotations

from pathlib import Path
import subprocess
import sys

from testagent.contracts import CommandsConfig, TargetProfile
from testagent.probes import GuardrailsProbe, ProbeContext
from testagent.sandbox import resolve_command_executable
from testagent.store import FindingsStore
from testagent.ui import mine_static_ui_seeds


def test_resolve_command_executable_and_guardrails_tool_unavailable(tmp_path: Path) -> None:
    repo = tmp_path / "g_repo"
    sb = tmp_path / "g_sb"
    repo.mkdir()
    sb.mkdir()

    # 1. python resolves to current interpreter when repo has no custom .venv.
    resolved_py = resolve_command_executable(["python", "-V"], repo=repo)
    assert resolved_py[0] == sys.executable
    assert resolved_py[1:] == ["-V"]

    # 2. ruff resolves cleanly via venv executable or `python -m ruff`.
    resolved_ruff = resolve_command_executable(["ruff", "--version"], repo=repo)
    assert Path(resolved_ruff[0]).is_file()
    assert ("ruff" in Path(resolved_ruff[0]).name.lower()) or resolved_ruff[:3] == [sys.executable, "-m", "ruff"]

    # Real GuardrailsProbe run using ["ruff", "--version"] must pass cleanly via runner resolution.
    prof_ok = TargetProfile(
        name="v08_guard_ok",
        repo=str(repo),
        commands=CommandsConfig(
            full_suite=["pytest", "-q"],
            targeted=["pytest", "-q"],
            guardrails=["ruff", "--version"],
        ),
    )
    with FindingsStore("v08_guard_ok") as store:
        out_ok = GuardrailsProbe().run(
            ProbeContext(profile=prof_ok, exec_dir=sb, target_sha="gsha0", run_id="r_g0", store=store)
        )
        assert out_ok.status == "ok"

    # 3. Missing guardrail executable emits explicit tool_unavailable instead of raising FileNotFoundError.
    prof = TargetProfile(
        name="v08_guard_missing",
        repo=str(repo),
        commands=CommandsConfig(
            full_suite=["pytest", "-q"],
            targeted=["pytest", "-q"],
            guardrails=["__nonexistent_testagent_tool_xyz__", "--check"],
        ),
    )
    with FindingsStore("v08_guard_missing") as store:
        out = GuardrailsProbe().run(
            ProbeContext(profile=prof, exec_dir=sb, target_sha="gsha1", run_id="r_g1", store=store)
        )
        assert out.status == "tool_unavailable"
        assert "executable_not_found" in out.summary["reason"]

    # 4. Bare pytest resolves to target `.venv` `python -m pytest` even when `.venv` has no `pytest.exe`.
    venv_repo = tmp_path / "venv_repo"
    venv_py = venv_repo / ".venv" / ("Scripts" if sys.platform == "win32" else "bin") / (
        "python.exe" if sys.platform == "win32" else "python"
    )
    venv_py.parent.mkdir(parents=True)
    venv_py.write_text("", encoding="utf-8")
    assert resolve_command_executable(["pytest", "-q"], repo=venv_repo) == [str(venv_py), "-m", "pytest", "-q"]


def test_mine_static_ui_seeds_filters_backend_api_and_parameterized_routes(tmp_path: Path) -> None:
    repo = tmp_path / "api_seed_repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        '''
from fastapi import FastAPI
app = FastAPI()

@app.get("/")
def home():
    return "<a href='/login'>Login</a><a href='/settings'>Settings</a>"

@app.get("/api/auth/status")
def auth_status():
    return {}

@app.post("/api/users/{user_id}")
def update_user():
    return {}

@app.get("/healthz")
def healthz():
    return {"ok": True}

@app.get("/ws/stream")
def ws_stream():
    return {}
''',
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)

    seeds = mine_static_ui_seeds(repo)
    routes = seeds["routes"]
    assert "/" in routes
    assert "/login" in routes
    assert "/settings" in routes
    assert "/api/auth/status" not in routes
    assert "/api/users/{user_id}" not in routes
    assert "/healthz" not in routes
    assert "/ws/stream" not in routes


def test_smart_ui_autodetection_for_streaming_and_login_app(tmp_path: Path) -> None:
    import tomllib
    from testagent.config import detect_repo_profile, render_profile_toml
    from testagent.contracts import TargetProfile

    repo = tmp_path / "stream_web"
    repo.mkdir()
    (repo / "requirements.txt").write_text("fastapi\nuvicorn\nspacy\n", encoding="utf-8")
    (repo / "main.py").write_text(
        'from fastapi import FastAPI\napp = FastAPI()\n@app.get("/login")\ndef login(): return "login"\n',
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)

    prof, stack = detect_repo_profile(repo)
    assert stack == "python"
    assert prof.ui.ready_url == "/login"
    assert prof.ui.wait_until == "domcontentloaded"
    assert prof.ui.warmup_routes == ["/"]
    assert prof.ui.navigation_timeout_ms == 20000

    rendered = render_profile_toml(prof)
    assert "check_security_headers" in rendered
    reloaded = TargetProfile.model_validate(tomllib.loads(rendered))
    assert reloaded.ui.wait_until == "domcontentloaded"
    assert reloaded.ui.ready_url == "/login"
