"""Tests for TestSuiteProbe, StaticLintProbe, GuardrailsProbe, and baseline regression."""

from __future__ import annotations

from pathlib import Path
import subprocess
import sys

import pytest

from testagent.contracts import CommandsConfig, TargetProfile
from testagent.probes import GuardrailsProbe, ProbeContext, StaticLintProbe, TestSuiteProbe
from testagent.sandbox import ExecSandbox
from testagent.targets import OntologyAgentTargetAdapter
from testagent.store import FindingsStore


def _git_commit(repo: Path, msg: str) -> str:
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", msg], cwd=repo, check=True, capture_output=True)
    return subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()


def test_oa_parallel_probe_summary_regex() -> None:
    line = "=== Parallel Probe Summary (4 workers): 1608 passed, 0 failed, 0 deselected, 0 subtests passed in 347.25s ==="
    adapter = OntologyAgentTargetAdapter()
    assert adapter.parse_test_output(line) == (1608, 0)
    assert adapter.parse_test_output("unrelated noise") is None


def test_probes_suite_flaky_regression_lint_and_guardrails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "fixture_repo"
    (repo / "pkg").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)

    (repo / "pyproject.toml").write_text('[tool.ruff.lint]\nselect = ["F"]\n', encoding="utf-8")
    (repo / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "pkg" / "mod.py").write_text("import os\n\ndef add(a, b):\n    return a + b\n", encoding="utf-8")
    (repo / "tests" / "test_ok.py").write_text("def test_pass():\n    assert True\n", encoding="utf-8")
    (repo / "tests" / "test_bad.py").write_text("def test_always_ok_initially():\n    assert True\n", encoding="utf-8")

    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True, capture_output=True)
    sha1 = _git_commit(repo, "passing baseline")

    # Commit 2: introduce a hard failure and a flaky test driven by FLAKY_COUNTER.
    (repo / "tests" / "test_bad.py").write_text("def test_hard_fail():\n    assert False\n", encoding="utf-8")
    (repo / "tests" / "test_flaky.py").write_text(
        "import os\nfrom pathlib import Path\n\n"
        "def test_flaky_once():\n"
        "    p = Path(os.environ['FLAKY_COUNTER'])\n"
        "    n = int(p.read_text()) if p.exists() else 0\n"
        "    p.write_text(str(n + 1))\n"
        "    assert n >= 1\n",
        encoding="utf-8",
    )
    sha2 = _git_commit(repo, "add hard fail and flaky")

    counter_file = tmp_path / "flaky_counter.txt"
    monkeypatch.setenv("FLAKY_COUNTER", str(counter_file))

    pytest_cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"]
    prof = TargetProfile(
        name="fixture",
        repo=str(repo),
        commands=CommandsConfig(
            full_suite=pytest_cmd,
            targeted=pytest_cmd,
            guardrails=[sys.executable, "-c", "import sys; print('guardrail fail'); sys.exit(2)"],
        ),
    )

    with FindingsStore("fixture") as store:
        # First run at sha1 establishes clean baseline (failed == 0).
        with ExecSandbox(prof, sha1) as sb1:
            out1 = TestSuiteProbe().run(
                ProbeContext(profile=prof, exec_dir=sb1, target_sha=sha1, run_id="r1", store=store)
            )
            assert out1.status == "ok"
            assert out1.summary["passed"] == 2
            assert out1.summary["failed"] == 0

        # Second run at sha2 detects flaky + hard failure flagged as regression.
        with ExecSandbox(prof, sha2) as sb2:
            ctx2 = ProbeContext(profile=prof, exec_dir=sb2, target_sha=sha2, run_id="r2", store=store)
            out2 = TestSuiteProbe().run(ctx2)
            assert out2.status == "ok"
            assert out2.summary["passed"] == 1
            assert out2.summary["failed"] == 2
            assert out2.summary["flaky"] == 1
            assert out2.summary["hard_failed"] == 1
            cats = {f.rule_id: f.category for f in out2.findings}
            assert cats["flaky_test"] == "flaky"
            assert cats["test_failure"] == "regression"

            lint_out = StaticLintProbe().run(ctx2)
            assert lint_out.status == "ok"
            assert any(f.rule_id == "F401" and f.path == "pkg/mod.py" for f in lint_out.findings)

            guard_out = GuardrailsProbe().run(ctx2)
            assert guard_out.status == "ok"
            assert len(guard_out.findings) == 1
            assert guard_out.findings[0].category == "rule_violation"
            assert guard_out.findings[0].rule_id == "guardrails"


def test_static_lint_severity_classification(tmp_path: Path) -> None:
    repo = tmp_path / "lint_repo"
    repo.mkdir()
    (repo / "pyproject.toml").write_text(
        '[tool.ruff.lint]\nselect = ["F821", "S110", "B023", "BLE001", "I001"]\n',
        encoding="utf-8",
    )
    (repo / "sample.py").write_text(
        "import sys\n"
        "import os\n\n"
        "def bad():\n"
        "    fns = [lambda: i for i in range(2)]\n"
        "    try:\n"
        "        return missing_symbol + len(fns)\n"
        "    except Exception:\n"
        "        pass\n"
        "    return sys.version\n",
        encoding="utf-8",
    )

    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True, capture_output=True)
    sha = _git_commit(repo, "lint severity cases")

    pytest_cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"]
    prof = TargetProfile(
        name="lint_fixture",
        repo=str(repo),
        commands=CommandsConfig(full_suite=pytest_cmd, targeted=pytest_cmd),
    )

    with FindingsStore("lint_fixture") as store:
        with ExecSandbox(prof, sha) as sb:
            out = StaticLintProbe().run(
                ProbeContext(profile=prof, exec_dir=sb, target_sha=sha, run_id="r_lint", store=store)
            )
            assert out.status == "ok"
            by_code = {f.rule_id: f for f in out.findings}
            assert by_code["F821"].severity == "high"
            assert by_code["F821"].category == "bug"
            assert by_code["S110"].severity == "medium"
            assert by_code["S110"].category == "rule_violation"
            assert by_code["B023"].severity == "medium"
            assert by_code["BLE001"].severity == "medium"
            assert by_code["I001"].severity == "low"
            counts = out.summary["by_severity"]
            assert counts["high"] >= 1
            assert counts["medium"] >= 3
            assert counts["low"] >= 1


def test_static_lint_f821_runtime_vs_annotation_and_diff_only(tmp_path: Path) -> None:
    repo = tmp_path / "lint_diff_repo"
    repo.mkdir()
    (repo / "pyproject.toml").write_text(
        '[tool.ruff.lint]\nselect = ["F821"]\n',
        encoding="utf-8",
    )
    (repo / "legacy.py").write_text(
        "def old_bug():\n"
        "    return OLD_MISSING_SYM\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True, capture_output=True)
    sha1 = _git_commit(repo, "legacy baseline")

    (repo / "typed_mod.py").write_text(
        "from __future__ import annotations\n\n"
        "def fn(arg: DeferredType) -> ReturnType:\n"
        "    local_var: list[LocalAnnType] = []\n"
        "    return RUNTIME_MISSING_NAME\n",
        encoding="utf-8",
    )
    sha2 = _git_commit(repo, "add runtime and annotation F821")

    pytest_cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"]
    prof = TargetProfile(
        name="lint_diff_fixture",
        repo=str(repo),
        commands=CommandsConfig(full_suite=pytest_cmd, targeted=pytest_cmd),
    )
    with FindingsStore("lint_diff_fixture") as store:
        with ExecSandbox(prof, sha2) as sb:
            out_all = StaticLintProbe().run(
                ProbeContext(profile=prof, exec_dir=sb, target_sha=sha2, run_id="r_all", store=store)
            )
            assert out_all.status == "ok"
            assert out_all.summary["f821_runtime"] == 2
            assert out_all.summary["f821_annotation_only"] == 3

            ann_findings = [f for f in out_all.findings if "[annotation-only]" in f.title]
            assert len(ann_findings) == 3
            assert all(f.severity == "medium" and f.category == "rule_violation" for f in ann_findings)

            rt_findings = [f for f in out_all.findings if f.rule_id == "F821" and f.severity == "high"]
            assert len(rt_findings) == 2
            assert all(f.category == "bug" for f in rt_findings)

            out_diff = StaticLintProbe().run(
                ProbeContext(
                    profile=prof,
                    exec_dir=sb,
                    target_sha=sha2,
                    run_id="r_diff",
                    store=store,
                    diff_range=f"{sha1}..{sha2}",
                    diff_only=True,
                )
            )
            assert out_diff.status == "ok"
            assert out_diff.summary["diff_only"] is True
            assert out_diff.summary["filtered_baseline_findings"] == 1
            assert all(f.path == "typed_mod.py" for f in out_diff.findings)
            assert out_diff.summary["f821_runtime"] == 1
            assert out_diff.summary["f821_annotation_only"] == 3


def test_test_suite_multi_rerun_catches_flaky_on_second_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "flaky2_repo"
    (repo / "tests").mkdir(parents=True)
    (repo / "tests" / "test_flaky2.py").write_text(
        "import os\nfrom pathlib import Path\n\n"
        "def test_needs_two_reruns():\n"
        "    p = Path(os.environ['FLAKY2_COUNTER'])\n"
        "    n = int(p.read_text()) if p.exists() else 0\n"
        "    p.write_text(str(n + 1))\n"
        "    assert n >= 2\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True, capture_output=True)
    sha = _git_commit(repo, "flaky needing 2 reruns")

    pytest_cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"]
    prof = TargetProfile(
        name="flaky2_fixture",
        repo=str(repo),
        commands=CommandsConfig(full_suite=pytest_cmd, targeted=pytest_cmd),
    )
    counter_file = tmp_path / "flaky2_counter.txt"
    monkeypatch.setenv("FLAKY2_COUNTER", str(counter_file))

    with FindingsStore("flaky2_fixture") as store:
        with ExecSandbox(prof, sha) as sb:
            out_two = TestSuiteProbe(flaky_reruns=2).run(
                ProbeContext(profile=prof, exec_dir=sb, target_sha=sha, run_id="r_f2", store=store)
            )
            assert out_two.status == "ok"
            assert out_two.summary["flaky"] == 1
            assert out_two.summary["flaky_reruns"] == 2
            assert out_two.summary["hard_failed"] == 0
            assert out_two.findings[0].category == "flaky"

            counter_file.unlink()
            out_one = TestSuiteProbe(flaky_reruns=1).run(
                ProbeContext(profile=prof, exec_dir=sb, target_sha=sha, run_id="r_f1", store=store)
            )
            assert out_one.summary["flaky"] == 0
            assert out_one.summary["hard_failed"] == 1


def test_static_lint_sarif_diagnostics_and_junit_go_json_protocols(tmp_path: Path) -> None:
    import json as _json

    repo = tmp_path / "poly_proto_repo"
    (repo / "cmd").mkdir(parents=True)
    (repo / "web").mkdir(parents=True)
    (repo / "cmd" / "main.go").write_text("package main\nfunc main() {}\n", encoding="utf-8")
    (repo / "web" / "app.js").write_text("const x = 1;\n", encoding="utf-8")
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo, check=True, capture_output=True)
    sha1 = _git_commit(repo, "base")

    (repo / "web" / "app.js").write_text("const x = 1;\nlet y = missing;\n", encoding="utf-8")
    sha2 = _git_commit(repo, "touch web/app.js only")

    sarif_script = (
        "import json, sys; from pathlib import Path; "
        "out = Path(sys.argv[1]); "
        "doc = {'version':'2.1.0','runs':[{'tool':{'driver':{'name':'eslint'}},'results':["
        "{'ruleId':'no-undef','level':'error','message':{'text':'old err'},'locations':[{'physicalLocation':{'artifactLocation':{'uri':'cmd/main.go'},'region':{'startLine':1}}}]},"
        "{'ruleId':'no-undef','level':'error','message':{'text':'missing ident'},'locations':[{'physicalLocation':{'artifactLocation':{'uri':'web/app.js'},'region':{'startLine':2}}}]}"
        "]}]}; "
        "out.write_text(json.dumps(doc), encoding='utf-8')"
    )
    junit_script = (
        "import sys; from pathlib import Path; "
        "out = Path(sys.argv[1]); "
        "out.write_text('<testsuite tests=\"2\" failures=\"1\"><testcase classname=\"web.app\" name=\"test_ok\"/><testcase classname=\"web.app\" name=\"test_bad\" file=\"web/app.js\" line=\"2\"><failure message=\"boom\"/></testcase></testsuite>', encoding='utf-8'); "
        "sys.exit(1)"
    )
    targeted_script = "import sys; sys.exit(0)"

    prof_sarif = TargetProfile(
        name="sarif_junit",
        repo=str(repo),
        commands=CommandsConfig(
            lint_sarif=[sys.executable, "-c", sarif_script, "{sarif_out}"],
            syntax_check=[sys.executable, "-c", "import sys; sys.exit(0)"],
            full_suite=[sys.executable, "-c", junit_script, "{junit_out}"],
            targeted=[sys.executable, "-c", targeted_script, "{test_id}"],
        ),
    )
    with FindingsStore("sarif_junit") as store:
        with ExecSandbox(prof_sarif, sha2) as sb:
            out_lint = StaticLintProbe().run(
                ProbeContext(
                    profile=prof_sarif,
                    exec_dir=sb,
                    target_sha=sha2,
                    run_id="r_sj",
                    store=store,
                    diff_range=f"{sha1}..{sha2}",
                    diff_only=True,
                )
            )
            assert out_lint.status == "ok"
            assert out_lint.summary["protocol"] == "sarif"
            assert out_lint.summary["filtered_baseline_findings"] == 1
            assert len(out_lint.findings) == 1
            assert out_lint.findings[0].path == "web/app.js"
            assert out_lint.findings[0].severity == "high"

            out_suite = TestSuiteProbe(flaky_reruns=1).run(
                ProbeContext(profile=prof_sarif, exec_dir=sb, target_sha=sha2, run_id="r_sj_t", store=store)
            )
            assert out_suite.status == "ok"
            assert out_suite.summary["protocol"] == "junit_xml"
            assert out_suite.summary["passed"] == 1
            assert out_suite.summary["failed"] == 1
            assert out_suite.summary["flaky"] == 1

    go_json_lines = "\n".join(
        [
            _json.dumps({"Action": "run", "Package": "ex/pkg", "Test": "TestFlaky"}),
            _json.dumps({"Action": "fail", "Package": "ex/pkg", "Test": "TestFlaky"}),
            _json.dumps({"Action": "fail", "Package": "ex/pkg"}),
        ]
    )
    go_targeted = (
        "import json, sys; "
        "pkg, name = sys.argv[1], sys.argv[2]; "
        "assert pkg == 'ex/pkg' and name == 'TestFlaky'; "
        "print(json.dumps({'Action':'pass','Package':pkg,'Test':name}))"
    )
    prof_go = TargetProfile(
        name="go_proto",
        repo=str(repo),
        commands=CommandsConfig(
            lint_diagnostics=[sys.executable, "-c", "print('cmd/main.go:2:1: printf mismatch')"],
            full_suite=[sys.executable, "-c", f"print({go_json_lines!r}); import sys; sys.exit(1)", "-json"],
            targeted=[sys.executable, "-c", go_targeted, "{pkg}", "{test_name}", "-json"],
        ),
    )
    with FindingsStore("go_proto") as store:
        with ExecSandbox(prof_go, sha2) as sb:
            out_diag = StaticLintProbe().run(
                ProbeContext(profile=prof_go, exec_dir=sb, target_sha=sha2, run_id="r_g1", store=store)
            )
            assert out_diag.summary["protocol"] == "compiler_diagnostics"
            assert out_diag.findings[0].path == "cmd/main.go"

            out_go_ts = TestSuiteProbe(flaky_reruns=1).run(
                ProbeContext(profile=prof_go, exec_dir=sb, target_sha=sha2, run_id="r_g2", store=store)
            )
            assert out_go_ts.summary["protocol"] == "go_test_json"
            assert out_go_ts.summary["flaky"] == 1

