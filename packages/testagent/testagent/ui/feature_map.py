"""UI Feature Map state-transition discovery, coverage ledger, shortest-path replay, and Mermaid renderer."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from pathlib import Path
import re
from typing import Any, Sequence
from urllib.parse import urlparse

from testagent.contracts import (
    FeatureMap,
    UiOutcomeKind,
    UiStateNode,
    UiTransitionEdge,
    UiViewportConfig,
    is_loopback_host,
)
from testagent.paths import get_target_dir
from testagent.repo_reader import BatchGitReader, ls_files
from testagent.ui.browser import BrowserSession
from testagent.ui.snapshot import AriaSnapshot, capture_aria_snapshot
from testagent.ui.test_data import SyntheticTestDataFactory

_CANCEL_RE = re.compile(r"\b(cancel|back|close|dismiss|return|abort)\b", re.IGNORECASE)
_DESTRUCTIVE_RE = re.compile(r"\b(delete|destroy|drop|wipe|remove|purge|logout|sign\s*out|signout)\b", re.IGNORECASE)
_ROUTE_HREF_RE = re.compile(r"""(?:href|to|path|route)\s*[:=]\s*['"](/[^'"#?\s]*|/)['"]""", re.IGNORECASE)
_FASTAPI_ROUTE_RE = re.compile(r"""@\w+\.(?:get|post|put|delete|route)\(\s*['"](/[^'"]*)['"]""")
_GO_ROUTE_RE = re.compile(r"""(?:HandleFunc|GET|POST|Handle)\(\s*['"](/[^'"]*)['"]""")
_INPUT_NAME_RE = re.compile(r"""<input[^>]*\bname=['"]([^'"]+)['"]""", re.IGNORECASE)


@dataclass(frozen=True)
class FeatureMapCoverage:
    """Quantitative state and branch-transition coverage metrics computed from a FeatureMap."""

    total_states: int
    total_edges: int
    verified_edges: int
    failed_edges: int
    regressed_edges: int
    untested_edges: int
    state_coverage: float
    edge_coverage: float
    uncovered_edge_ids: list[str]
    regressed_edge_ids: list[str]


def get_feature_map_path(target: str) -> Path:
    """Return local persistent FeatureMap path under TESTAGENT_HOME/<target>/."""
    return get_target_dir(target) / "feature_map.json"


def load_feature_map(target: str) -> FeatureMap | None:
    """Load persisted FeatureMap for `target`, or None if not created yet."""
    path = get_feature_map_path(target)
    if not path.is_file():
        return None
    return FeatureMap.model_validate_json(path.read_text(encoding="utf-8"))


def save_feature_map(feature_map: FeatureMap) -> Path:
    """Persist `feature_map` as UTF-8 JSON under TESTAGENT_HOME/<target>/."""
    path = get_feature_map_path(feature_map.target)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(feature_map.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return path


def _is_non_ui_route(rt: str) -> bool:
    """Return True if `rt` looks like a backend API, WebSocket, asset, or parameterized route."""
    low = rt.strip().lower()
    if low in {"/api", "/health", "/healthz", "/metrics", "/ready", "/readyz", "/openapi.json"}:
        return True
    if any(
        low.startswith(pref)
        for pref in ("/api/", "/graphql", "/health", "/metrics", "/ws/", "/openapi", "/docs", "/redoc", "/static/", "/assets/")
    ):
        return True
    if any(tok in low for tok in ("{", "}", "%7b", "%7d", "/:")):
        return True
    return False


def mine_static_ui_seeds(repo: Path, *, rev: str = "HEAD") -> dict[str, Any]:
    """Read-only static extraction of candidate UI routes and form field names."""
    routes: list[str] = ["/"]
    seen_routes: set[str] = {"/"}
    input_names: list[str] = []
    seen_inputs: set[str] = set()

    ui_exts = (".html", ".htm", ".js", ".jsx", ".ts", ".tsx", ".vue", ".svelte", ".py", ".go")
    try:
        tracked = ls_files(repo, rev=rev)
    except Exception:
        return {"routes": routes, "input_names": input_names}

    candidates = [p for p in tracked if p.lower().endswith(ui_exts)][:250]
    if not candidates:
        return {"routes": routes, "input_names": input_names}

    with BatchGitReader(repo, rev=rev) as reader:
        for rel in candidates:
            txt = reader.read_text(rel)
            if not txt:
                continue
            for pat in (_ROUTE_HREF_RE, _FASTAPI_ROUTE_RE, _GO_ROUTE_RE):
                for m in pat.finditer(txt):
                    rt = m.group(1).strip()
                    if not rt.startswith("/") or rt.startswith("//"):
                        continue
                    if len(rt) > 80 or any(rt.endswith(s) for s in (".css", ".js", ".png", ".svg", ".ico", ".jpg")):
                        continue
                    if _is_non_ui_route(rt):
                        continue
                    if rt not in seen_routes:
                        seen_routes.add(rt)
                        routes.append(rt)
            for m in _INPUT_NAME_RE.finditer(txt):
                inp = m.group(1).strip()
                if inp and inp not in seen_inputs:
                    seen_inputs.add(inp)
                    input_names.append(inp)

    return {"routes": routes[:50], "input_names": input_names[:60]}


def _state_id_for(snap: AriaSnapshot, used_ids: dict[str, str]) -> str:
    """Create a deterministic, human-readable state ID keyed by `(route, aria_signature)`."""
    key = f"{snap.route}|{snap.aria_signature}"
    if key in used_ids:
        return used_ids[key]
    slug = re.sub(r"[^a-zA-Z0-9]+", "_", snap.route.strip("/")).strip("_") or "root"
    sid = f"{slug}_{snap.aria_signature[:6]}"
    used_ids[key] = sid
    return sid


def _is_error_page(snap: AriaSnapshot, telemetry_failed: bool) -> bool:
    if telemetry_failed:
        return True
    txt = f"{snap.title} {snap.text_summary[:300]}".lower()
    return any(tok in txt for tok in ("404 not found", "internal server error", "invalid ", "error:", "required"))


def _fill_form_and_submit(page: Any, snap: AriaSnapshot, payload: dict[str, str]) -> bool:
    """Fill captured form inputs from `payload` and click the primary submit button."""
    filled = False
    for node in snap.nodes:
        if node.tag in {"input", "textarea", "select"} and node.input_type not in {"submit", "button", "reset"}:
            val = payload.get(node.field_name, "")
            loc = page.locator(f'[data-ta-ref="{node.ref}"]')
            try:
                if node.tag == "select" and val:
                    loc.select_option(val, timeout=3000)
                elif node.input_type in {"checkbox", "radio"}:
                    if val.lower() == "true":
                        loc.check(timeout=3000)
                elif node.input_type == "file" and val:
                    loc.set_input_files(val, timeout=3000)
                else:
                    loc.fill(val, timeout=3000)
                filled = True
            except Exception:
                continue

    if not filled and snap.form_fields:
        return False

    submit_nodes = [
        n
        for n in snap.nodes
        if (n.tag == "button" or n.input_type in {"submit", "button"})
        and not n.disabled
        and not _CANCEL_RE.search(n.name)
        and not _DESTRUCTIVE_RE.search(n.name)
    ]
    if not submit_nodes:
        return False

    target_btn = submit_nodes[0]
    try:
        # Bypass browser native HTML5 constraint bubble when intentionally testing validation_error
        page.evaluate(
            "(ref) => { const el = document.querySelector(`[data-ta-ref='${ref}']`); "
            "if (el && el.form) el.form.noValidate = true; }",
            target_btn.ref,
        )
        page.locator(f'[data-ta-ref="{target_btn.ref}"]').click(timeout=5000)
        page.wait_for_load_state("domcontentloaded", timeout=5000)
        return True
    except Exception:
        return False


def crawl_feature_map(
    session: BrowserSession,
    *,
    target: str,
    seed_routes: Sequence[str] = ("/",),
    max_states: int = 30,
    existing: FeatureMap | None = None,
    viewport: UiViewportConfig | None = None,
    fixture_dir: Path | None = None,
) -> FeatureMap:
    """Bounded Playwright BFS discovery building states, multi-branch edges, and regression tags."""
    vp = viewport or UiViewportConfig(name="desktop", width=1280, height=800)
    data_factory = SyntheticTestDataFactory(fixture_dir=fixture_dir)

    prev_edges_by_key: dict[tuple[str, str, str], UiTransitionEdge] = {}
    if existing is not None:
        for edge in existing.edges:
            prev_edges_by_key[(edge.from_state, edge.trigger, edge.outcome_kind)] = edge

    states_by_id: dict[str, UiStateNode] = {}
    edges_by_key: dict[tuple[str, str, str], UiTransitionEdge] = {}
    key_to_state_id: dict[str, str] = {}
    visited_states: set[str] = set()
    queue: deque[tuple[str, list[str]]] = deque()
    for rt in seed_routes:
        clean_rt = rt if rt.startswith("/") else f"/{rt}"
        queue.append((clean_rt, []))

    edge_counter = 0

    def _record_state(snap: AriaSnapshot, preconds: list[str]) -> UiStateNode:
        sid = _state_id_for(snap, key_to_state_id)
        if sid not in states_by_id:
            controls = [f"{n.role}:{n.name or n.ref}" for n in snap.nodes if n.role in {"button", "link", "textbox", "combobox"}]
            states_by_id[sid] = UiStateNode(
                id=sid,
                route=snap.route,
                aria_signature=snap.aria_signature,
                title=snap.title,
                preconditions=list(preconds),
                form_fields=list(snap.form_fields),
                interactive_controls=controls[:40],
            )
        return states_by_id[sid]

    def _add_edge(
        *,
        from_state: str,
        to_state: str,
        trigger: str,
        outcome_kind: UiOutcomeKind,
        data_profile: str,
        broken: bool,
    ) -> None:
        nonlocal edge_counter
        ekey = (from_state, trigger, outcome_kind)
        if ekey in edges_by_key:
            return
        edge_counter += 1
        prev = prev_edges_by_key.get(ekey)
        if broken:
            status = "regressed" if (prev is not None and prev.status == "verified") else "failed"
        else:
            if prev is not None and prev.status == "verified" and prev.to_state != to_state:
                status = "regressed"
            else:
                status = "verified"
        edges_by_key[ekey] = UiTransitionEdge(
            id=f"e{edge_counter}_{outcome_kind}",
            from_state=from_state,
            to_state=to_state,
            trigger=trigger,
            outcome_kind=outcome_kind,
            data_profile=data_profile,
            status=status,
        )

    while queue and len(states_by_id) < max(1, int(max_states)):
        route_or_url, preconds = queue.popleft()
        target_url = route_or_url if "://" in route_or_url else f"{session.base_url}{route_or_url}"

        with session.open_page(vp) as mp:
            try:
                mp.page.goto(target_url, wait_until="domcontentloaded", timeout=8000)
            except Exception:
                continue
            snap = capture_aria_snapshot(mp.page)
            src_node = _record_state(snap, preconds)
            if src_node.id in visited_states:
                continue
            visited_states.add(src_node.id)

            # 1) Explore same-origin links & Cancel/Back buttons
            link_targets: list[tuple[str, str, UiOutcomeKind]] = []
            for n in snap.nodes:
                if n.tag == "a" and n.href and not n.href.startswith(("#", "javascript:", "mailto:")):
                    parsed = urlparse(n.href)
                    if parsed.scheme and parsed.netloc and not is_loopback_host(n.href):
                        continue
                    rel_dest = parsed.path or "/"
                    kind: UiOutcomeKind = "cancel_back" if _CANCEL_RE.search(n.name) else "happy_path"
                    link_targets.append((n.ref, rel_dest, kind))

            for ref, rel_dest, kind in link_targets[:10]:
                dest_url = f"{session.base_url}{rel_dest if rel_dest.startswith('/') else '/' + rel_dest}"
                with session.open_page(vp) as mp2:
                    try:
                        mp2.page.goto(dest_url, wait_until="domcontentloaded", timeout=8000)
                        dest_snap = capture_aria_snapshot(mp2.page)
                        dest_node = _record_state(dest_snap, [src_node.id])
                        broken = bool(mp2.telemetry.page_errors) or any(
                            nf.status is not None and nf.status >= 400 and nf.url.startswith(session.base_url)
                            for nf in mp2.telemetry.network_failures
                        )
                        _add_edge(
                            from_state=src_node.id,
                            to_state=dest_node.id,
                            trigger=f"navigate {rel_dest}",
                            outcome_kind=kind,
                            data_profile="navigation",
                            broken=broken,
                        )
                        if dest_node.id not in visited_states and len(states_by_id) < max_states:
                            queue.append((dest_snap.route, [*preconds, src_node.id]))
                    except Exception:
                        _add_edge(
                            from_state=src_node.id,
                            to_state=src_node.id,
                            trigger=f"navigate {rel_dest}",
                            outcome_kind=kind,
                            data_profile="navigation",
                            broken=True,
                        )

            # 2) Explore form submissions across outcome_kind profiles
            if snap.form_fields:
                profiles: list[UiOutcomeKind] = ["happy_path", "validation_error"]
                if any(f.field_type.lower() == "password" for f in snap.form_fields):
                    profiles.append("auth_or_permission")
                for kind in profiles:
                    payload = data_factory.build_form_payload(snap.form_fields, outcome_kind=kind)
                    with session.open_page(vp) as mp_form:
                        try:
                            mp_form.page.goto(target_url, wait_until="domcontentloaded", timeout=8000)
                            form_snap = capture_aria_snapshot(mp_form.page)
                            submitted = _fill_form_and_submit(mp_form.page, form_snap, payload)
                            if not submitted:
                                continue
                            after_snap = capture_aria_snapshot(mp_form.page)
                            dest_node = _record_state(after_snap, [*preconds, src_node.id])
                            http_5xx = any(
                                nf.status is not None and nf.status >= 500 for nf in mp_form.telemetry.network_failures
                            )
                            http_4xx = any(
                                nf.status is not None and 400 <= nf.status < 500 for nf in mp_form.telemetry.network_failures
                            )
                            stalled = after_snap.route == form_snap.route and after_snap.aria_signature == form_snap.aria_signature
                            if kind == "happy_path":
                                broken = bool(mp_form.telemetry.page_errors) or http_5xx or http_4xx or _is_error_page(after_snap, stalled)
                            else:
                                broken = bool(mp_form.telemetry.page_errors) or http_5xx
                            _add_edge(
                                from_state=src_node.id,
                                to_state=dest_node.id,
                                trigger=f"submit_form:{kind}",
                                outcome_kind=kind,
                                data_profile=kind,
                                broken=broken,
                            )
                            if kind == "happy_path" and not broken and dest_node.id not in visited_states and len(states_by_id) < max_states:
                                queue.append((after_snap.url, [*preconds, src_node.id]))
                        except Exception:
                            _add_edge(
                                from_state=src_node.id,
                                to_state=src_node.id,
                                trigger=f"submit_form:{kind}",
                                outcome_kind=kind,
                                data_profile=kind,
                                broken=True,
                            )

            # 3) Probe non-destructive SPA buttons/tabs/menuitems & Modal Escape dismissal
            spa_controls = [
                n
                for n in snap.nodes
                if ((n.tag == "button" and n.input_type != "submit") or n.role in {"tab", "menuitem"})
                and not n.disabled
                and not _DESTRUCTIVE_RE.search(n.name)
                and not _CANCEL_RE.search(n.name)
            ]
            for ctrl in spa_controls[:8]:
                ctrl_label = (ctrl.name or ctrl.ref).strip()[:50]
                with session.open_page(vp) as mp_spa:
                    try:
                        mp_spa.page.goto(target_url, wait_until="domcontentloaded", timeout=8000)
                        _ = capture_aria_snapshot(mp_spa.page)
                        mp_spa.page.locator(f'[data-ta-ref="{ctrl.ref}"]').click(timeout=4000)
                        mp_spa.page.wait_for_timeout(120)
                        after_spa = capture_aria_snapshot(mp_spa.page)
                        if after_spa.route != src_node.route or after_spa.aria_signature != src_node.aria_signature:
                            dest_node = _record_state(after_spa, [*preconds, src_node.id])
                            broken = bool(mp_spa.telemetry.page_errors) or any(
                                nf.status is not None and nf.status >= 500 for nf in mp_spa.telemetry.network_failures
                            )
                            _add_edge(
                                from_state=src_node.id,
                                to_state=dest_node.id,
                                trigger=f"click:{ctrl_label}",
                                outcome_kind="happy_path",
                                data_profile="spa_interaction",
                                broken=broken,
                            )
                            if any(node.role == "dialog" for node in after_spa.nodes):
                                mp_spa.page.keyboard.press("Escape")
                                mp_spa.page.wait_for_timeout(120)
                                esc_snap = capture_aria_snapshot(mp_spa.page)
                                if esc_snap.aria_signature != after_spa.aria_signature:
                                    esc_dest = _record_state(esc_snap, preconds)
                                    _add_edge(
                                        from_state=dest_node.id,
                                        to_state=esc_dest.id,
                                        trigger="press:Escape",
                                        outcome_kind="cancel_back",
                                        data_profile="modal_dismiss",
                                        broken=False,
                                    )
                    except Exception:
                        continue

    # Carry forward previously verified edges whose origin disappeared or broke as regressed
    used_edge_ids = {edge.id for edge in edges_by_key.values()}
    for ekey, prev in prev_edges_by_key.items():
        if ekey not in edges_by_key and prev.from_state in states_by_id and prev.status == "verified":
            target_id = prev.to_state if prev.to_state in states_by_id else prev.from_state
            carry_id = prev.id
            if carry_id in used_edge_ids:
                while True:
                    edge_counter += 1
                    candidate = f"e{edge_counter}_{prev.outcome_kind}"
                    if candidate not in used_edge_ids:
                        carry_id = candidate
                        break
            used_edge_ids.add(carry_id)
            edges_by_key[ekey] = prev.model_copy(
                update={"id": carry_id, "to_state": target_id, "status": "regressed"}
            )

    return FeatureMap(
        target=target,
        version=(existing.version + 1) if existing is not None else 1,
        states=list(states_by_id.values()),
        edges=list(edges_by_key.values()),
    )


def shortest_precondition_path(
    feature_map: FeatureMap,
    start_state_id: str,
    target_state_id: str,
) -> list[UiTransitionEdge] | None:
    """Return shortest non-failing transition path from `start_state_id` to `target_state_id`."""
    if start_state_id == target_state_id:
        return []
    adj: dict[str, list[UiTransitionEdge]] = {}
    for edge in feature_map.edges:
        if edge.status in {"failed", "regressed"}:
            continue
        adj.setdefault(edge.from_state, []).append(edge)

    visited: set[str] = {start_state_id}
    queue: deque[tuple[str, list[UiTransitionEdge]]] = deque([(start_state_id, [])])
    while queue:
        cur, path = queue.popleft()
        for edge in adj.get(cur, ()):
            nxt = edge.to_state
            new_path = [*path, edge]
            if nxt == target_state_id:
                return new_path
            if nxt not in visited:
                visited.add(nxt)
                queue.append((nxt, new_path))
    return None


def select_impacted_routes(
    feature_map: FeatureMap,
    changed_files: Sequence[str],
    repo: Path,
    *,
    rev: str = "HEAD",
) -> list[str]:
    """Return FeatureMap routes likely impacted by `changed_files` (fallback to all state routes)."""
    all_routes = list(dict.fromkeys(s.route for s in feature_map.states if s.route)) or ["/"]
    if not changed_files:
        return all_routes
    matched_routes: set[str] = set()
    known_routes = set(all_routes)
    try:
        with BatchGitReader(repo, rev=rev) as reader:
            for rel in changed_files:
                txt = reader.read_text(rel)
                if not txt:
                    continue
                for pat in (_ROUTE_HREF_RE, _FASTAPI_ROUTE_RE, _GO_ROUTE_RE):
                    for m in pat.finditer(txt):
                        rt = m.group(1).strip()
                        if rt in known_routes:
                            matched_routes.add(rt)
    except Exception:
        return all_routes
    if not matched_routes:
        return all_routes
    return [rt for rt in all_routes if rt in matched_routes]


def compute_coverage(feature_map: FeatureMap) -> FeatureMapCoverage:
    """Compute quantitative state and transition-edge coverage from `feature_map`."""
    total_states = len(feature_map.states)
    total_edges = len(feature_map.edges)
    verified = [e for e in feature_map.edges if e.status == "verified"]
    failed = [e for e in feature_map.edges if e.status == "failed"]
    regressed = [e for e in feature_map.edges if e.status == "regressed"]
    untested = [e for e in feature_map.edges if e.status == "untested"]

    touched_states: set[str] = set()
    for e in [*verified, *failed, *regressed]:
        touched_states.add(e.from_state)
        touched_states.add(e.to_state)
    state_cov = (len(touched_states) / total_states) if total_states else 0.0
    edge_cov = ((len(verified) + len(failed)) / total_edges) if total_edges else 0.0

    return FeatureMapCoverage(
        total_states=total_states,
        total_edges=total_edges,
        verified_edges=len(verified),
        failed_edges=len(failed),
        regressed_edges=len(regressed),
        untested_edges=len(untested),
        state_coverage=round(state_cov, 4),
        edge_coverage=round(edge_cov, 4),
        uncovered_edge_ids=[e.id for e in untested],
        regressed_edge_ids=[e.id for e in regressed],
    )


def render_feature_map_mermaid(feature_map: FeatureMap) -> str:
    """Render a valid Mermaid `stateDiagram-v2` showing states and annotated branch outcomes."""
    lines = ["stateDiagram-v2"]
    if not feature_map.states:
        lines.append("    [*] --> empty")
        return "\n".join(lines)

    id_map: dict[str, str] = {}
    for idx, st in enumerate(feature_map.states):
        safe = re.sub(r"[^a-zA-Z0-9_]", "_", st.id)
        if not safe or safe[0].isdigit():
            safe = f"S_{safe}"
        if safe in id_map.values():
            safe = f"{safe}_{idx}"
        id_map[st.id] = safe

    lines.append(f"    [*] --> {id_map[feature_map.states[0].id]}")
    for st in feature_map.states:
        label = (st.route or st.id).replace('"', "'")
        lines.append(f'    state "{label}" as {id_map[st.id]}')

    for edge in feature_map.edges:
        src = id_map.get(edge.from_state)
        dst = id_map.get(edge.to_state)
        if not src or not dst:
            continue
        trig = edge.trigger.replace('"', "'").replace(":", " ")
        lines.append(f"    {src} --> {dst}: {trig} [{edge.outcome_kind} | {edge.status}]")

    return "\n".join(lines)
