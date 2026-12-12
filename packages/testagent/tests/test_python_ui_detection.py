"""Offline tests for nested Python UI framework detection (Streamlit, Gradio) and fail-loud +ui diagnostics."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from testagent import cli
from testagent.config import (
    detect_repo_profile,
    has_python_ui_dependency,
    load_target_profile,
    render_profile_toml,
)
from testagent.paths import get_target_dir
from testagent.sandbox import ExecSandbox
from testagent.smart import build_smart_plan
from testagent.targets.triage import profile_repository
from testagent.ui.server import SandboxAppServer


def _commit_repo(repo: Path, files: dict[str, str]) -> str:
    repo.mkdir(parents=True, exist_ok=True)
    for rel, txt in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(txt, encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)
    return subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()


def test_nested_streamlit_app_detected_and_triaged_with_ui_trait(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "student_streamlit_repo"
    _commit_repo(
        repo,
        {
            "student_app/requirements_student.txt": "streamlit>=1.35.0\npandas>=2.0\n",
            "student_app/dashboard.py": "import streamlit as st\nst.title('Student Portal')\n",
        },
    )

    prof, stack = detect_repo_profile(repo, name="student_streamlit_repo")
    assert stack == "python"
    assert prof.ui.start_cmd[:5] == ["python", "-m", "streamlit", "run", "student_app/dashboard.py"]
    assert "--server.headless" in prof.ui.start_cmd
    assert "{port}" in prof.ui.start_cmd
    assert prof.ui.ready_url == "/_stcore/health"
    assert prof.ui.wait_until == "domcontentloaded"

    _, fp = profile_repository(repo, target_name="student_streamlit_repo")
    assert fp.has_ui_surface is True
    assert any("profile.ui" in item for item in fp.trait_evidence["ui"])

    assert cli.main(["plan", str(repo), "--confirm"]) == 0
    plan_out = capsys.readouterr().out
    assert "+ui" in plan_out

    assert cli.main(["check", str(repo), "--mode", "quick", "--dry-run"]) == 0
    dry_out = capsys.readouterr().out
    assert "+ui" in dry_out
    loaded = load_target_profile(get_target_dir("student_streamlit_repo") / "profile.toml")
    assert loaded.ui.ready_url == "/_stcore/health"
    assert subprocess.run(
        ["git", "-C", str(repo), "status", "--porcelain"], capture_output=True, text=True, check=True
    ).stdout == ""


def test_nested_gradio_env_roundtrip_and_sandbox_port_host_expansion(tmp_path: Path) -> None:
    repo = tmp_path / "gradio_app_repo"
    sha = _commit_repo(
        repo,
        {
            "ui_app/requirements_ui.txt": "gradio>=4.0\n",
            "ui_app/demo.py": (
                "import http.server, os\n"
                "def _unused_stub():\n"
                "    return 'gr.Blocks()'\n"
                "port = int(os.environ['GRADIO_SERVER_PORT'])\n"
                "host = os.environ['GRADIO_SERVER_NAME']\n"
                "class H(http.server.BaseHTTPRequestHandler):\n"
                "    def do_GET(self):\n"
                "        self.send_response(200); self.end_headers(); self.wfile.write(b'ok')\n"
                "    def log_message(self, *a): pass\n"
                "http.server.ThreadingHTTPServer((host, port), H).serve_forever()\n"
            ),
        },
    )

    prof, _ = detect_repo_profile(repo, name="gradio_app_repo")
    assert prof.ui.start_cmd == ["python", "ui_app/demo.py"]
    assert prof.ui.wait_until == "domcontentloaded"
    assert prof.ui.env == {"GRADIO_SERVER_NAME": "{host}", "GRADIO_SERVER_PORT": "{port}"}

    prof_path = tmp_path / "gradio.profile.toml"
    prof_path.write_text(render_profile_toml(prof), encoding="utf-8")
    roundtrip = load_target_profile(prof_path)
    assert roundtrip.ui.env == {"GRADIO_SERVER_NAME": "{host}", "GRADIO_SERVER_PORT": "{port}"}

    local_prof = roundtrip.model_copy(
        update={"ui": roundtrip.ui.model_copy(update={"start_cmd": [sys.executable, "ui_app/demo.py"], "ready_timeout_s": 10.0})}
    )
    with ExecSandbox(local_prof, sha) as exec_dir, SandboxAppServer(local_prof, exec_dir) as base_url:
        assert base_url.startswith("http://127.0.0.1:")


def test_fail_loud_when_ui_trait_active_without_ui_config_and_no_cli_false_positive(tmp_path: Path) -> None:
    repo_dep_only = tmp_path / "dep_only_streamlit"
    _commit_repo(
        repo_dep_only,
        {
            "student_app/requirements_student.txt": "streamlit>=1.35.0\n",
            "student_app/helper.py": "def helper():\n    return 1\n",
        },
    )
    _, fp_dep = profile_repository(repo_dep_only, target_name="dep_only_streamlit")
    assert fp_dep.has_ui_surface is True
    assert "python_ui_dep:student_app/requirements_student.txt" in fp_dep.trait_evidence["ui"]
    _, plan_dep = build_smart_plan(str(repo_dep_only), mode="quick")
    assert "ui" in plan_dep.traits
    assert any("ui_trait_unconfigured" in n for n in plan_dep.notes)

    repo = tmp_path / "plain_cli_repo"
    _commit_repo(
        repo,
        {
            "requirements.txt": "click>=8.0\n",
            "cli_tool.py": "def run():\n    return 42\n",
        },
    )

    prof, fp = profile_repository(repo, target_name="plain_cli_repo")
    assert prof.ui.start_cmd == [] and prof.ui.base_url == ""
    assert fp.has_ui_surface is False

    _, plan = build_smart_plan(str(repo), mode="quick", traits="+ui")
    assert "ui" in plan.traits
    assert any("ui_trait_unconfigured" in n for n in plan.notes)

    _, code_plan = build_smart_plan(str(repo), mode="quick", focus="code", traits="+ui")
    assert not any("ui_trait_unconfigured" in n for n in code_plan.notes)


def test_python_ui_detection_ignores_comments_helper_modules_uvicorn_prose_and_quotes_toml_keys(
    tmp_path: Path,
) -> None:
    assert has_python_ui_dependency("requirements.txt", "# streamlit>=1.35.0\nclick>=8.0\n") is False
    assert (
        has_python_ui_dependency(
            "pyproject.toml",
            '[project]\nname = "demo"\ndescription = "Migrated away from gradio"\ndependencies = ["click>=8"]\n',
        )
        is False
    )
    assert (
        has_python_ui_dependency(
            "pyproject.toml",
            '[project]\nname = "demo"\ndependencies = ["streamlit>=1.35"]\n',
        )
        is True
    )

    repo_comments = tmp_path / "commented_deps_repo"
    _commit_repo(
        repo_comments,
        {
            "requirements.txt": "# streamlit>=1.35.0\nclick>=8.0\n",
            "main.py": "# TODO: consider uvicorn later\ndef run():\n    return 1\n",
        },
    )
    prof_c, fp_c = profile_repository(repo_comments, target_name="commented_deps_repo")
    assert prof_c.ui.start_cmd == []
    assert fp_c.has_ui_surface is False

    repo_multi = tmp_path / "multi_streamlit_repo"
    _commit_repo(
        repo_multi,
        {
            "student_app/requirements.txt": "streamlit>=1.35.0\n",
            "student_app/components.py": "import streamlit as st\ndef card():\n    st.write('x')\n",
            "student_app/student_portal.py": (
                "import streamlit as st\nst.set_page_config(page_title='Portal')\nst.write('home')\n"
            ),
        },
    )
    prof_m, _ = detect_repo_profile(repo_multi, name="multi_streamlit_repo")
    assert prof_m.ui.start_cmd[:5] == ["python", "-m", "streamlit", "run", "student_app/student_portal.py"]

    env_prof = prof_m.model_copy(
        update={"ui": prof_m.ui.model_copy(update={"env": {"NORMAL_KEY": "1", "\u914d\u7f6e": "abc"}})}
    )
    env_toml = tmp_path / "nonascii.toml"
    env_toml.write_text(render_profile_toml(env_prof), encoding="utf-8")
    loaded_env = load_target_profile(env_toml)
    assert loaded_env.ui.env == {"NORMAL_KEY": "1", "\u914d\u7f6e": "abc"}
