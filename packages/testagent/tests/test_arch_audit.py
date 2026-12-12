"""Offline tests for v0.9 A1 deterministic ArchMap, schema v3, and ArchAuditProbe."""

from __future__ import annotations

from pathlib import Path
import sqlite3
import subprocess

import pytest

from testagent import cli
from testagent.arch import build_arch_map, load_arch_map, render_arch_map_mermaid
from testagent.config import render_profile_toml
from testagent.contracts import ArchConfig, CommandsConfig, TargetProfile
from testagent.paths import get_target_dir
from testagent.probes import PROBE_REGISTRY, ProbeContext
from testagent.store import SCHEMA_VERSION, FindingsStore


def _git_init_and_commit(repo: Path, msg: str = "init") -> str:
    if not (repo / ".git").exists():
        subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.name", "Tester"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "--allow-empty", "-m", msg], check=True, capture_output=True)
    return subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def _write_files(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")


def test_arch_audit_detects_python_cycles_duplicates_ssot_dead_and_shallow(tmp_path: Path) -> None:
    repo = tmp_path / "py_arch"
    dup_body_a = """
def compute_score_a(items, factor):
    total = 0
    for idx, val in enumerate(items):
        if val > 0:
            step = val * factor + idx
            if step % 2 == 0:
                total += step
            else:
                total += step + 1
        elif val < 0:
            total -= abs(val)
    return total
"""
    dup_body_b = """
def compute_score_b(records, weight):
    acc = 0
    for pos, num in enumerate(records):
        if num > 0:
            cur = num * weight + pos
            if cur % 2 == 0:
                acc += cur
            else:
                acc += cur + 1
        elif num < 0:
            acc -= abs(num)
    return acc
"""
    _write_files(
        repo,
        {
            "pkg/__init__.py": "from pkg.a import alpha\n",
            "pkg/a.py": (
                "import os\n"
                "from pkg.b import beta\n"
                "TOKEN = os.environ.get('SHARED_SECRET_URL', '')\n"
                "def alpha():\n    return beta()\n"
                + dup_body_a
            ),
            "pkg/b.py": (
                "import os\n"
                "from pkg.a import compute_score_a\n"
                "TOKEN = os.getenv('SHARED_SECRET_URL')\n"
                "def beta():\n    return compute_score_a([1, 2], 3)\n"
                + dup_body_b
            ),
            "pkg/c.py": (
                "import os\n"
                "URL = os.environ['SHARED_SECRET_URL']\n"
                "def helper_c():\n    return URL\n"
            ),
            "pkg/shallow_facade.py": (
                "from pkg.c import helper_c\n"
                "def wrapped():\n"
                "    return helper_c()\n"
            ),
            "pkg/orphan_mod.py": (
                "def nobody_calls_me():\n"
                "    return 42\n"
            ),
            "pkg/cli.py": (
                "from pkg.a import alpha\n"
                "def run_cli():\n    return alpha()\n"
                "if __name__ == '__main__':\n    run_cli()\n"
            ),
        },
    )
    sha = _git_init_and_commit(repo)
    prof = TargetProfile(
        name="py_arch",
        repo=str(repo),
        commands=CommandsConfig(full_suite=["pytest", "-q"], targeted=["pytest", "-q"]),
        arch=ArchConfig(duplicate_min_lines=8),
    )

    with FindingsStore(prof.name) as store:
        ctx = ProbeContext(
            profile=prof,
            exec_dir=repo,
            target_sha=sha,
            run_id="run_arch_1",
            store=store,
        )
        out = PROBE_REGISTRY["arch_audit"].run(ctx)

    assert out.status == "ok"
    rules = {f.rule_id for f in out.findings}
    assert "arch_cycle" in rules
    assert "arch_duplicate_impl" in rules
    assert "arch_ssot_drift" in rules
    assert "arch_shallow_module" in rules
    assert "arch_dead_module" in rules
    assert all(f.category == "architecture" and f.status == "proven" for f in out.findings)

    dead_paths = {f.path for f in out.findings if f.rule_id == "arch_dead_module"}
    assert "pkg/orphan_mod.py" in dead_paths
    assert "pkg/__init__.py" not in dead_paths
    assert "pkg/cli.py" not in dead_paths

    reloaded = load_arch_map("py_arch")
    assert reloaded is not None
    assert reloaded.metrics.cycle_count == 1
    assert reloaded.metrics.entropy_score > 0
    mermaid = render_arch_map_mermaid(reloaded)
    assert mermaid.startswith("flowchart LR")
    assert "==>|cycle|" in mermaid


def test_arch_map_polyglot_js_ts_and_go_cycles(tmp_path: Path) -> None:
    ts_repo = tmp_path / "ts_repo"
    _write_files(
        ts_repo,
        {
            "src/a.ts": "import { bFn } from './b';\nexport function aFn() { return bFn(); }\n",
            "src/b.ts": "import { aFn } from './a';\nexport function bFn() { return aFn(); }\n",
            "src/index.ts": "export { aFn } from './a';\n",
        },
    )
    ts_map, _ = build_arch_map(ts_repo, target="ts_arch")
    assert ts_map.metrics.total_modules == 3
    assert any(set(cyc) == {"src/a.ts", "src/b.ts"} for cyc in ts_map.cycles)

    go_repo = tmp_path / "go_repo"
    _write_files(
        go_repo,
        {
            "go.mod": "module example.com/demo\n\ngo 1.22\n",
            "pkgalpha/alpha.go": 'package pkgalpha\nimport "example.com/demo/pkgbeta"\nfunc Alpha() int { return pkgbeta.Beta() }\n',
            "pkgbeta/beta.go": 'package pkgbeta\nimport "example.com/demo/pkgalpha"\nfunc Beta() int { return pkgalpha.Alpha() }\n',
        },
    )
    go_map, _ = build_arch_map(go_repo, target="go_arch")
    assert go_map.metrics.total_modules == 2
    assert any(set(cyc) == {"pkgalpha/alpha.go", "pkgbeta/beta.go"} for cyc in go_map.cycles)


def test_arch_temporal_coupling_and_cli_arch_map(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = tmp_path / "cochange_repo"
    _write_files(
        repo,
        {
            "dir_a/x.py": "def fx():\n    return 0\n",
            "dir_b/y.py": "def fy():\n    return 0\n",
            "dir_c/z.py": "def fz():\n    return 0\n",
        },
    )
    _git_init_and_commit(repo, "c0")
    for idx in range(1, 5):
        _write_files(
            repo,
            {
                "dir_a/x.py": f"def fx():\n    return {idx}\n",
                "dir_b/y.py": f"def fy():\n    return {idx}\n",
            },
        )
        sha = _git_init_and_commit(repo, f"c{idx}")

    prof = TargetProfile(
        name="cochange_arch",
        repo=str(repo),
        commands=CommandsConfig(full_suite=["pytest", "-q"], targeted=["pytest", "-q"]),
        arch=ArchConfig(co_change_min_commits=4, co_change_min_ratio=0.6),
    )
    tdir = get_target_dir(prof.name)
    tdir.mkdir(parents=True, exist_ok=True)
    (tdir / "profile.toml").write_text(render_profile_toml(prof), encoding="utf-8")

    with FindingsStore(prof.name) as store:
        ctx = ProbeContext(profile=prof, exec_dir=repo, target_sha=sha, run_id="run_co_1", store=store)
        out = PROBE_REGISTRY["arch_audit"].run(ctx)

    tc_findings = [f for f in out.findings if f.rule_id == "arch_temporal_coupling"]
    assert len(tc_findings) == 1
    assert "dir_a/x.py" in tc_findings[0].title and "dir_b/y.py" in tc_findings[0].title

    rc = cli.main(["arch", "map", "--target", prof.name, "--mermaid"])
    stdout = capsys.readouterr().out
    assert rc == 0
    assert "Entropy:" in stdout
    assert "```mermaid" in stdout
    assert "flowchart LR" in stdout


def test_store_migrates_v2_to_v3_with_arch_baselines(tmp_path: Path) -> None:
    db_path = tmp_path / "v2.db"
    conn = sqlite3.connect(str(db_path))
    conn.executescript(
        """
        CREATE TABLE runs (run_id TEXT PRIMARY KEY, target TEXT, target_sha TEXT, since_sha TEXT, started_at TEXT, finished_at TEXT, status TEXT, matrix_hash TEXT);
        CREATE TABLE findings (fingerprint TEXT PRIMARY KEY, target TEXT, first_seen_run TEXT, last_seen_run TEXT, status TEXT, lifecycle TEXT, severity TEXT, category TEXT, json TEXT);
        CREATE TABLE finding_events (id INTEGER PRIMARY KEY AUTOINCREMENT, fingerprint TEXT, run_id TEXT, event TEXT, detail TEXT, created_at TEXT);
        CREATE TABLE receipts (receipt_id TEXT PRIMARY KEY, run_id TEXT, endpoint_id TEXT, tier INTEGER, model TEXT, driver TEXT, role TEXT, prompt_sha256_16 TEXT, latency_ms REAL, tokens_in INTEGER, tokens_out INTEGER, ok INTEGER, error_kind TEXT, matrix_hash TEXT, created_at TEXT);
        CREATE TABLE egress_ledger (id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, endpoint_id TEXT, tier INTEGER, matrix_hash TEXT, files_sent INTEGER, files_denied INTEGER, spans_tokenized_by_category_json TEXT, audit_result TEXT, created_at TEXT);
        CREATE TABLE baselines (id INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT, sha TEXT, passed INTEGER, failed INTEGER, created_at TEXT);
        CREATE TABLE ui_coverage_ledger (id INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT, run_id TEXT, sha TEXT, total_states INTEGER, total_edges INTEGER, verified_edges INTEGER, failed_edges INTEGER, regressed_edges INTEGER, state_coverage REAL, edge_coverage REAL, created_at TEXT);
        CREATE TABLE ui_baselines (id INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT, sha TEXT, route TEXT, viewport TEXT, screenshot_path TEXT, pixel_sha256_16 TEXT, created_at TEXT);
        INSERT INTO baselines (target, sha, passed, failed, created_at) VALUES ('t', 'abc', 10, 0, '2026-01-01T00:00:00Z');
        """
    )
    conn.execute("PRAGMA user_version = 2")
    conn.commit()
    conn.close()

    with FindingsStore("t", db_path=db_path) as store:
        assert int(store._conn.execute("PRAGMA user_version").fetchone()[0]) == SCHEMA_VERSION
        base = store.last_baseline()
        assert base == ("abc", 10, 0)
        assert store.last_arch_baseline() is None


def test_arch_map_keeps_package_test_data_and_avoids_phantom_barrel_cycle(tmp_path: Path) -> None:
    repo = tmp_path / "pkg_testdata"
    _write_files(
        repo,
        {
            "pkg/__init__.py": "from pkg.consumer import run\n",
            "pkg/test_data.py": "def make_data():\n    return {'ok': True}\n",
            "pkg/consumer.py": "from pkg.test_data import make_data\ndef run():\n    return make_data()\n",
        },
    )
    arch_map, _ = build_arch_map(repo, target="pkg_testdata")
    mod_ids = {m.id for m in arch_map.modules}
    assert "pkg/test_data.py" in mod_ids
    assert arch_map.cycles == []
    assert any(
        e.kind == "import" and e.from_module == "pkg/consumer.py" and e.to_module == "pkg/test_data.py"
        for e in arch_map.edges
    )


def test_arch_map_excludes_vendor_minified_and_respects_html_script_entrypoints(tmp_path: Path) -> None:
    repo = tmp_path / "web_app"
    _write_files(
        repo,
        {
            "static/vendor/d3.min.js": "function vendored(){return 1;}\n",
            "static/third_party/lib.js": "function tp(){return 2;}\n",
            "static/js/app.min.js": "function minified(){return 3;}\n",
            "static/index.html": (
                "<!doctype html><html><body>\n"
                '<script src="/static/js/core.js?v=1"></script>\n'
                '<script src="./js/panel.js#main"></script>\n'
                '<script src="https://cdn.example.com/ext.js"></script>\n'
                "</body></html>\n"
            ),
            "static/js/core.js": "function initCore() { return 1; }\n",
            "static/js/panel.js": "function initPanel() { return 2; }\n",
            "static/js/unused_script.js": "function neverLoaded() { return 3; }\n",
            "app/server.py": "def run():\n    return 'ok'\n",
        },
    )
    arch_map, meta = build_arch_map(repo, target="web_app")
    mod_ids = {m.id for m in arch_map.modules}
    assert "static/vendor/d3.min.js" not in mod_ids
    assert "static/third_party/lib.js" not in mod_ids
    assert "static/js/app.min.js" not in mod_ids
    assert "static/js/core.js" in mod_ids
    assert "static/js/panel.js" in mod_ids
    assert "static/js/core.js" not in meta["dead_modules"]
    assert "static/js/panel.js" not in meta["dead_modules"]
    assert "static/js/unused_script.js" in meta["dead_modules"]
