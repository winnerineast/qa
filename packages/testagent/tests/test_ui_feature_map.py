"""Offline tests for v0.4 Milestone U3 Feature Map, SyntheticTestDataFactory, and store migration."""

from __future__ import annotations

from pathlib import Path
import sqlite3
import subprocess
import sys

import pytest

from testagent.contracts import CommandsConfig, TargetProfile, UiConfig, UiFormFieldSchema, UiTransitionEdge
from testagent.store import SCHEMA_VERSION, FindingsStore
from testagent.ui import (
    BrowserSession,
    SandboxAppServer,
    SyntheticTestDataFactory,
    check_playwright_available,
    compute_coverage,
    crawl_feature_map,
    load_feature_map,
    mine_static_ui_seeds,
    render_feature_map_mermaid,
    save_feature_map,
    shortest_precondition_path,
)

_JOURNEY_SERVER_PY = '''
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sys
from urllib.parse import parse_qs

BREAK_LOGIN = Path("break_login.flag")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return
    def _html(self, status: int, body: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))
    def do_GET(self):
        if self.path == "/login":
            self._html(200, """<!doctype html><html><head><title>Login</title></head><body>
<h1>Login Page</h1>
<form method="post" action="/login">
  <label for="email">Email</label>
  <input id="email" name="email" type="email" required />
  <label for="pw">Password</label>
  <input id="pw" name="password" type="password" required />
  <button type="submit">Login</button>
  <a href="/">Cancel</a>
</form></body></html>""")
            return
        if self.path == "/landing":
            self._html(200, """<!doctype html><html><head><title>Landing</title></head><body>
<h1>Dashboard</h1>
<a href="/settings">Settings</a>
<a href="/">Home</a>
</body></html>""")
            return
        if self.path == "/settings":
            self._html(200, """<!doctype html><html><head><title>Settings</title></head><body>
<h1>Account Settings</h1>
<a href="/landing">Back</a>
</body></html>""")
            return
        self._html(200, """<!doctype html><html><head><title>Home</title></head><body>
<h1>Home</h1>
<a href="/login">Sign In</a>
</body></html>""")
    def do_POST(self):
        ln = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(ln).decode("utf-8", errors="replace")
        form = parse_qs(raw, keep_blank_values=True)
        email = (form.get("email") or [""])[0].strip()
        pw = (form.get("password") or [""])[0]
        if BREAK_LOGIN.exists():
            self._html(500, "<h1>Internal Server Error</h1>")
            return
        if not email or "@" not in email:
            self._html(200, """<!doctype html><html><head><title>Login</title></head><body>
<h1>Login Page</h1><p role="alert">Error: valid email is required</p>
<form method="post" action="/login">
  <input id="email" name="email" type="email" required />
  <input id="pw" name="password" type="password" required />
  <button type="submit">Login</button>
  <a href="/">Cancel</a>
</form></body></html>""")
            return
        if pw != "ValidPass!2026":
            self._html(200, """<!doctype html><html><head><title>Login</title></head><body>
<h1>Login Page</h1><p role="alert">Invalid credentials</p>
<form method="post" action="/login">
  <input id="email" name="email" type="email" required />
  <input id="pw" name="password" type="password" required />
  <button type="submit">Login</button>
  <a href="/">Cancel</a>
</form></body></html>""")
            return
        self.send_response(302)
        self.send_header("Location", "/landing")
        self.end_headers()

if __name__ == "__main__":
    port = int(sys.argv[1])
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
'''


def test_synthetic_test_data_factory_and_store_v1_migration(tmp_path: Path) -> None:
    factory = SyntheticTestDataFactory(fixture_dir=tmp_path / "fixtures")
    schema = [
        UiFormFieldSchema(name="email", field_type="email", label="Email", required=True),
        UiFormFieldSchema(name="password", field_type="password", label="Password", required=True),
        UiFormFieldSchema(name="age", field_type="number", min_value="18", max_value="99"),
        UiFormFieldSchema(name="avatar", field_type="file", accept="image/png"),
    ]
    pos = factory.build_form_payload(schema, outcome_kind="happy_path")
    assert pos["email"].endswith("@example.test")
    assert pos["password"] == "ValidPass!2026"
    assert int(pos["age"]) >= 18
    assert Path(pos["avatar"]).is_file() and Path(pos["avatar"]).read_bytes().startswith(b"\x89PNG")

    neg = factory.build_form_payload(schema, outcome_kind="validation_error")
    assert neg["email"] == ""
    auth_bad = factory.build_form_payload(schema, outcome_kind="auth_or_permission")
    assert auth_bad["password"] != pos["password"]

    # v1 findings.db migrates cleanly to SCHEMA_VERSION (2) and records coverage + baselines
    v1_db = tmp_path / "v1.db"
    conn = sqlite3.connect(str(v1_db))
    conn.execute("CREATE TABLE runs (run_id TEXT PRIMARY KEY)")
    conn.execute("PRAGMA user_version = 1")
    conn.commit()
    conn.close()

    with FindingsStore("mig", db_path=v1_db) as store:
        assert int(store._conn.execute("PRAGMA user_version").fetchone()[0]) == SCHEMA_VERSION
        store.record_ui_coverage(
            run_id="r1",
            sha="abc",
            total_states=4,
            total_edges=5,
            verified_edges=4,
            failed_edges=0,
            regressed_edges=1,
            state_coverage=1.0,
            edge_coverage=0.8,
        )
        cov_row = store.last_ui_coverage()
        assert cov_row is not None and cov_row["regressed_edges"] == 1
        store.record_ui_baseline(
            sha="abc", route="/", viewport="desktop", screenshot_path="x.png", pixel_sha256_16="0123456789abcdef"
        )
        base_row = store.last_ui_baseline("/", "desktop")
        assert base_row is not None and base_row["pixel_sha256_16"] == "0123456789abcdef"


def test_feature_map_discovery_precondition_path_regression_and_mermaid(tmp_path: Path) -> None:
    ok, reason = check_playwright_available()
    if not ok:
        pytest.skip(f"Playwright browser unavailable in environment: {reason}")

    repo = tmp_path / "journey_repo"
    sb = tmp_path / "journey_sb"
    for d in (repo, sb):
        d.mkdir(parents=True, exist_ok=True)
        (d / "server.py").write_text(_JOURNEY_SERVER_PY, encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)

    seeds = mine_static_ui_seeds(repo)
    assert "/login" in seeds["routes"]
    assert "/settings" in seeds["routes"]
    assert "email" in seeds["input_names"]

    prof = TargetProfile(
        name="u3_journey",
        repo=str(repo),
        commands=CommandsConfig(full_suite=["pytest", "-q"], targeted=["pytest", "-q"]),
        ui=UiConfig(start_cmd=[sys.executable, "server.py", "{port}"], ready_url="/", ready_timeout_s=10.0),
    )

    with SandboxAppServer(prof, sb) as base_url:
        with BrowserSession(base_url) as bs:
            fm = crawl_feature_map(bs, target="u3_journey", seed_routes=["/"], max_states=12)

    save_feature_map(fm)
    reloaded = load_feature_map("u3_journey")
    assert reloaded is not None
    routes = {s.route for s in reloaded.states}
    assert {"/", "/login", "/landing", "/settings"}.issubset(routes)

    outcomes = {e.outcome_kind for e in reloaded.edges}
    assert {"happy_path", "cancel_back", "validation_error", "auth_or_permission"}.issubset(outcomes)

    home_st = next(s.id for s in reloaded.states if s.route == "/")
    settings_st = next(s.id for s in reloaded.states if s.route == "/settings")
    path = shortest_precondition_path(reloaded, home_st, settings_st)
    assert path is not None and len(path) >= 2
    assert path[0].from_state == home_st and path[-1].to_state == settings_st

    mermaid = render_feature_map_mermaid(reloaded)
    assert mermaid.startswith("stateDiagram-v2")
    assert "happy_path | verified" in mermaid
    assert "cancel_back | verified" in mermaid

    cov = compute_coverage(reloaded)
    assert cov.total_states >= 4
    assert cov.verified_edges >= 4

    # Simulate regression: break POST /login (returns 500) and verify regressed edge tagging
    (sb / "break_login.flag").write_text("1", encoding="utf-8")
    with SandboxAppServer(prof, sb) as base_url:
        with BrowserSession(base_url) as bs:
            fm_reg = crawl_feature_map(bs, target="u3_journey", seed_routes=["/"], max_states=12, existing=reloaded)
    cov_reg = compute_coverage(fm_reg)
    assert cov_reg.regressed_edges >= 1
    assert any(e.status == "regressed" for e in fm_reg.edges)


def test_crawl_feature_map_regressed_carry_forward_avoids_edge_id_collision(tmp_path: Path) -> None:
    ok, reason = check_playwright_available()
    if not ok:
        pytest.skip(f"Playwright unavailable: {reason}")

    repo = tmp_path / "repo_col"
    sb = tmp_path / "sb_col"
    repo.mkdir()
    sb.mkdir()
    for d in (repo, sb):
        (d / "server.py").write_text(_JOURNEY_SERVER_PY, encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "init"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@t.local"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Tester"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)

    prof = TargetProfile(
        name="u3_collision",
        repo=str(repo),
        commands=CommandsConfig(full_suite=["pytest", "-q"], targeted=["pytest", "-q"]),
        ui=UiConfig(start_cmd=[sys.executable, "server.py", "{port}"], ready_url="/", ready_timeout_s=10.0),
    )

    with SandboxAppServer(prof, sb) as base_url:
        with BrowserSession(base_url) as bs:
            fm = crawl_feature_map(bs, target="u3_collision", seed_routes=["/"], max_states=12)

    home_st = next(s.id for s in fm.states if s.route == "/")
    colliding_existing = fm.model_copy(
        update={
            "edges": [
                UiTransitionEdge(
                    id="e1_happy_path",
                    from_state=home_st,
                    to_state=home_st,
                    trigger="navigate /vanished_link",
                    outcome_kind="happy_path",
                    data_profile="navigation",
                    status="verified",
                )
            ]
        }
    )

    with SandboxAppServer(prof, sb) as base_url:
        with BrowserSession(base_url) as bs:
            fm_col = crawl_feature_map(
                bs,
                target="u3_collision",
                seed_routes=["/"],
                max_states=12,
                existing=colliding_existing,
            )

    edge_ids = [e.id for e in fm_col.edges]
    assert len(edge_ids) == len(set(edge_ids))
    assert any(e.trigger == "navigate /vanished_link" and e.status == "regressed" for e in fm_col.edges)
