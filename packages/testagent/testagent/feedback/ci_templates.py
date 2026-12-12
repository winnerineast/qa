"""CI/CD workflow template generators for GitHub Actions and GitLab CI."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

CiProvider = Literal["github", "gitlab"]
_VALID_PROVIDERS = frozenset({"github", "gitlab"})
_UI_PROBES = frozenset({"ui_smoke", "ui_user_sim", "ui_vision"})


def _has_ui_probe(probes: str) -> bool:
    tokens = {p.strip() for p in probes.split(",") if p.strip()}
    return bool(tokens & _UI_PROBES)


def render_github_actions_workflow(
    target: str,
    *,
    probes: str = "test_suite,static_lint,guardrails,ui_smoke",
    fail_on: str = "high",
    testagent_repo: str | None = None,
) -> str:
    """Render a GitHub Actions workflow YAML running TestAgent SARIF + Feature Map CI gate."""
    clean_target = target.strip()
    if not clean_target:
        raise ValueError("CI template target must be non-empty")

    ext_repo = (testagent_repo or "").strip()
    prefix = "_testagent/" if ext_repo else ""
    py_env_block = "        env:\n          PYTHONPATH: _testagent\n" if ext_repo else ""
    needs_ui = _has_ui_probe(probes)

    checkout_testagent = ""
    if ext_repo:
        checkout_testagent = (
            "      - uses: actions/checkout@v4\n"
            "        with:\n"
            f"          repository: {ext_repo}\n"
            "          path: _testagent\n"
        )

    ui_install = (
        f"          python -m pip install -r {prefix}requirements-ui.txt\n"
        "          python -m playwright install chromium --with-deps\n"
        if needs_ui
        else ""
    )

    return (
        "name: TestAgent Quality Gate\n\n"
        "on:\n"
        "  pull_request:\n"
        "  push:\n"
        "    branches: [main, master]\n\n"
        "permissions:\n"
        "  contents: read\n"
        "  security-events: write\n\n"
        "jobs:\n"
        "  testagent:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/checkout@v4\n"
        "        with:\n"
        "          fetch-depth: 2\n"
        f"{checkout_testagent}"
        "      - uses: actions/setup-python@v5\n"
        "        with:\n"
        "          python-version: '3.13'\n"
        "      - uses: actions/cache@v4\n"
        "        with:\n"
        "          path: ~/.local/share/testagent\n"
        f"          key: testagent-state-{clean_target}-${{{{ github.ref_name }}}}\n"
        "          restore-keys: |\n"
        f"            testagent-state-{clean_target}-\n"
        "      - name: Install TestAgent\n"
        "        run: |\n"
        f"          python -m pip install -r {prefix}requirements.txt\n"
        f"{ui_install}"
        "      - name: Run TestAgent CI Gate\n"
        "        id: testagent_run\n"
        "        continue-on-error: true\n"
        f"{py_env_block}"
        "        run: |\n"
        f"          python -m testagent.cli run --target {clean_target} --diff-only --probes {probes} --sarif report.sarif --fail-on {fail_on}\n"
        "      - name: Publish UI Feature Map Summary\n"
        "        if: always()\n"
        f"{py_env_block}"
        "        run: |\n"
        f"          python -m testagent.cli ui map --target {clean_target} --mermaid >> \"$GITHUB_STEP_SUMMARY\" || true\n"
        "      - name: Upload SARIF Report\n"
        "        if: always()\n"
        "        uses: github/codeql-action/upload-sarif@v3\n"
        "        with:\n"
        "          sarif_file: report.sarif\n"
        "      - name: Enforce Gate Exit Code\n"
        "        if: steps.testagent_run.outcome != 'success'\n"
        "        run: exit 1\n"
    )


def render_gitlab_ci_config(
    target: str,
    *,
    probes: str = "test_suite,static_lint,guardrails,ui_smoke",
    fail_on: str = "high",
    testagent_repo: str | None = None,
) -> str:
    """Render a GitLab CI job YAML running TestAgent SARIF + Feature Map CI gate."""
    clean_target = target.strip()
    if not clean_target:
        raise ValueError("CI template target must be non-empty")

    ext_repo = (testagent_repo or "").strip()
    prefix = "_testagent/" if ext_repo else ""
    needs_ui = _has_ui_probe(probes)

    clone_step = f"    - git clone --depth 1 {ext_repo} _testagent\n" if ext_repo else ""
    py_env = "    TESTAGENT_HOME: .cache/testagent\n    PYTHONPATH: _testagent\n" if ext_repo else "    TESTAGENT_HOME: .cache/testagent\n"
    ui_steps = (
        f"    - python -m pip install -r {prefix}requirements-ui.txt\n"
        "    - python -m playwright install chromium --with-deps\n"
        if needs_ui
        else ""
    )

    return (
        "testagent_gate:\n"
        "  image: python:3.13-slim\n"
        "  stage: test\n"
        "  variables:\n"
        "    GIT_DEPTH: '2'\n"
        f"{py_env}"
        "  cache:\n"
        "    paths:\n"
        "      - .cache/testagent\n"
        "  script:\n"
        f"{clone_step}"
        f"    - python -m pip install -r {prefix}requirements.txt\n"
        f"{ui_steps}"
        f"    - python -m testagent.cli run --target {clean_target} --diff-only --probes {probes} --sarif gl-sast-report.sarif --fail-on {fail_on}\n"
        f"    - python -m testagent.cli ui map --target {clean_target} --mermaid || true\n"
        "  artifacts:\n"
        "    when: always\n"
        "    reports:\n"
        "      sast: gl-sast-report.sarif\n"
    )


def write_ci_template(
    provider: CiProvider,
    target: str,
    output_path: Path,
    *,
    probes: str = "test_suite,static_lint,guardrails,ui_smoke",
    fail_on: str = "high",
    testagent_repo: str | None = None,
    overwrite: bool = False,
) -> Path:
    """Write rendered CI template for `provider` to `output_path`, refusing silent overwrites."""
    if provider not in _VALID_PROVIDERS:
        raise ValueError(f"Unsupported CI provider '{provider}' (expected one of {sorted(_VALID_PROVIDERS)})")
    out = Path(output_path)
    if out.exists() and not overwrite:
        raise FileExistsError(f"CI workflow already exists at {out} (pass overwrite=True to replace)")
    body = (
        render_github_actions_workflow(target, probes=probes, fail_on=fail_on, testagent_repo=testagent_repo)
        if provider == "github"
        else render_gitlab_ci_config(target, probes=probes, fail_on=fail_on, testagent_repo=testagent_repo)
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(body, encoding="utf-8")
    return out
