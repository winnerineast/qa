"""Deterministic multi-viewport UI/UX probe (`ui_smoke`) with visual baseline diffs."""

from __future__ import annotations

import hashlib
from pathlib import Path
import re
import struct
import subprocess
from typing import Any
from urllib.parse import urlparse
import zlib

from testagent.contracts import Evidence, FeatureMap, Finding, Severity, UiConfig, UiStateNode, UiTransitionEdge, UiViewportConfig
from testagent.paths import get_target_dir
from testagent.probes.base import ProbeContext, ProbeOutcome, make_fingerprint
from testagent.ui.browser import BrowserSession, check_playwright_available
from testagent.ui.feature_map import (
    compute_coverage,
    crawl_feature_map,
    load_feature_map,
    mine_static_ui_seeds,
    save_feature_map,
    select_impacted_routes,
)
from testagent.ui.replay import verify_reload_persistence
from testagent.ui.server import SandboxAppServer
from testagent.ui.smells import UI_SMELL_AUDIT_JS, evaluate_ui_smell_audit
from testagent.ui.snapshot import capture_aria_snapshot

_SENSITIVE_API_KEYS = frozenset(
    {
        "password_hash",
        "hashed_password",
        "private_key",
        "secret_key",
        "api_secret",
        "client_secret",
    }
)

_LAYOUT_A11Y_JS = """
() => {
  const vw = window.innerWidth || document.documentElement.clientWidth || 0;
  const vh = window.innerHeight || document.documentElement.clientHeight || 0;
  const scrollW = document.documentElement ? document.documentElement.scrollWidth : 0;
  const clientW = document.documentElement ? document.documentElement.clientWidth : 0;
  const horizontalOverflow = Math.max(0, scrollW - clientW);

  const isVisible = (el) => {
    const st = window.getComputedStyle(el);
    if (!st || st.display === 'none' || st.visibility === 'hidden' || parseFloat(st.opacity || '1') === 0) {
      return false;
    }
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };

  const brokenImages = [];
  for (const img of Array.from(document.images || [])) {
    if (img.complete && img.naturalWidth === 0) {
      brokenImages.push(img.getAttribute('src') || img.alt || '(img)');
    }
  }

  const cssTag = (el) => {
    const tag = el.tagName.toLowerCase();
    const idPart = el.id ? `#${el.id}` : '';
    const clsPart = typeof el.className === 'string' && el.className.trim()
      ? '.' + el.className.trim().split(/\\s+/).slice(0, 2).join('.')
      : '';
    return `${tag}${idPart}${clsPart}`;
  };

  const occludedControls = [];
  const controls = Array.from(document.querySelectorAll('a[href], button, input[type="submit"], input[type="button"]'));
  for (const el of controls) {
    if (!isVisible(el)) continue;
    const r = el.getBoundingClientRect();
    const cx = r.left + r.width / 2;
    const cy = r.top + r.height / 2;
    if (cx < 0 || cy < 0 || cx >= vw || cy >= vh) continue;
    const top = document.elementFromPoint(cx, cy);
    if (top && top !== el && !el.contains(top) && !top.contains(el)) {
      const topSt = window.getComputedStyle(top);
      if (topSt && (topSt.pointerEvents === 'none' || parseFloat(topSt.opacity || '1') === 0)) continue;
      const lbl = (el.innerText || el.getAttribute('aria-label') || el.getAttribute('value') || el.tagName).trim().slice(0, 50);
      occludedControls.push(`${cssTag(el)} ("${lbl}") blocked by ${cssTag(top)}`);
    }
  }

  const missingLabels = [];
  for (const inp of Array.from(document.querySelectorAll('input, textarea, select'))) {
    if (!isVisible(inp)) continue;
    const tp = (inp.getAttribute('type') || 'text').toLowerCase();
    if (['hidden', 'submit', 'button', 'reset'].includes(tp)) continue;
    const hasAria = Boolean((inp.getAttribute('aria-label') || '').trim() || (inp.getAttribute('aria-labelledby') || '').trim());
    const hasForLabel = inp.id ? Boolean(document.querySelector(`label[for="${CSS.escape(inp.id)}"]`)) : false;
    const hasParentLabel = Boolean(inp.closest('label'));
    const hasPlaceholder = Boolean((inp.getAttribute('placeholder') || '').trim());
    if (!hasAria && !hasForLabel && !hasParentLabel && !hasPlaceholder) {
      missingLabels.push(`${cssTag(inp)}[name="${inp.getAttribute('name') || ''}"]`);
    }
  }

  const keyboardUnreachable = [];
  for (const el of Array.from(document.querySelectorAll('div, span'))) {
    if (!isVisible(el)) continue;
    const st = window.getComputedStyle(el);
    const hasClick = el.hasAttribute('onclick') || st.cursor === 'pointer';
    if (!hasClick) continue;
    const hasTab = el.hasAttribute('tabindex');
    const hasRole = el.hasAttribute('role');
    if (!hasTab && !hasRole) {
      const txt = (el.innerText || '').trim().replace(/\\s+/g, ' ').slice(0, 40);
      keyboardUnreachable.push(`${cssTag(el)} ("${txt}")`);
    }
  }

  const parseRgb = (raw) => {
    if (!raw || raw === 'transparent') return null;
    const m = raw.match(/rgba?\\((\\d+),\\s*(\\d+),\\s*(\\d+)(?:,\\s*([0-9.]+))?\\)/i);
    if (!m) return null;
    const a = m[4] === undefined ? 1.0 : parseFloat(m[4]);
    if (a <= 0.05) return null;
    return [parseInt(m[1], 10), parseInt(m[2], 10), parseInt(m[3], 10)];
  };
  const relLum = (rgb) => {
    const norm = rgb.map((v) => {
      const c = v / 255.0;
      return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
    });
    return 0.2126 * norm[0] + 0.7152 * norm[1] + 0.0722 * norm[2];
  };
  const effectiveBg = (el) => {
    let cur = el;
    while (cur && cur.nodeType === 1) {
      const bg = parseRgb(window.getComputedStyle(cur).backgroundColor);
      if (bg) return bg;
      cur = cur.parentElement;
    }
    return [255, 255, 255];
  };

  const lowContrast = [];
  for (const el of Array.from(document.querySelectorAll('button, a[href], h1, h2, h3, label'))) {
    if (!isVisible(el)) continue;
    const txt = (el.innerText || el.textContent || '').trim().replace(/\\s+/g, ' ');
    if (!txt) continue;
    const st = window.getComputedStyle(el);
    const fg = parseRgb(st.color);
    if (!fg) continue;
    const bg = effectiveBg(el);
    const l1 = relLum(fg);
    const l2 = relLum(bg);
    const ratio = (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
    const fontSize = parseFloat(st.fontSize || '16');
    const fontWeight = parseInt(st.fontWeight || '400', 10) || 400;
    const minRatio = (fontSize >= 24 || (fontSize >= 18.66 && fontWeight >= 700)) ? 3.0 : 4.5;
    if (ratio < minRatio) {
      lowContrast.push(`${cssTag(el)} ("${txt.slice(0, 30)}" contrast=${ratio.toFixed(2)}<${minRatio})`);
    }
  }

  const focusableCount = Array.from(
    document.querySelectorAll(
      'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), '
      + 'select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
    )
  ).filter(isVisible).length;

  const rootTextLen = document.body ? (document.body.innerText || '').trim().length : 0;
  const visibleDialogs = Array.from(document.querySelectorAll('[role="dialog"]')).filter(isVisible).length;
  const cls = typeof window.__taCls === 'number' ? Math.round(window.__taCls * 10000) / 10000 : 0;
  return {
    horizontalOverflow,
    brokenImages: brokenImages.slice(0, 10),
    occludedControls: occludedControls.slice(0, 10),
    missingLabels: missingLabels.slice(0, 10),
    keyboardUnreachable: keyboardUnreachable.slice(0, 10),
    lowContrast: lowContrast.slice(0, 10),
    focusableCount,
    rootTextLen,
    visibleDialogs,
    cls,
  };
}
"""


def _paeth(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def _decode_png_rgb(path: Path) -> tuple[int, int, bytes] | None:
    """Decode an 8-bit RGB or RGBA PNG into `(width, height, rgb_bytes)` using stdlib zlib."""
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    if not raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return None
    pos = 8
    width = height = bit_depth = color_type = 0
    idat_chunks: list[bytes] = []
    while pos + 8 <= len(raw):
        length = struct.unpack(">I", raw[pos : pos + 4])[0]
        tag = raw[pos + 4 : pos + 8]
        data = raw[pos + 8 : pos + 8 + length]
        pos += 12 + length
        if tag == b"IHDR" and len(data) >= 13:
            width, height, bit_depth, color_type = struct.unpack(">IIBB", data[:10])
        elif tag == b"IDAT":
            idat_chunks.append(data)
        elif tag == b"IEND":
            break
    if bit_depth != 8 or color_type not in (2, 6) or width <= 0 or height <= 0:
        return None
    bpp = 3 if color_type == 2 else 4
    try:
        decomp = zlib.decompress(b"".join(idat_chunks))
    except zlib.error:
        return None
    stride = width * bpp
    expected = height * (1 + stride)
    if len(decomp) < expected:
        return None

    out = bytearray(height * width * 3)
    prev_row = bytearray(stride)
    for y in range(height):
        row_start = y * (1 + stride)
        ftype = decomp[row_start]
        scan = bytearray(decomp[row_start + 1 : row_start + 1 + stride])
        for i in range(stride):
            left = scan[i - bpp] if i >= bpp else 0
            up = prev_row[i]
            up_left = prev_row[i - bpp] if i >= bpp else 0
            if ftype == 1:
                scan[i] = (scan[i] + left) & 0xFF
            elif ftype == 2:
                scan[i] = (scan[i] + up) & 0xFF
            elif ftype == 3:
                scan[i] = (scan[i] + ((left + up) >> 1)) & 0xFF
            elif ftype == 4:
                scan[i] = (scan[i] + _paeth(left, up, up_left)) & 0xFF
        prev_row = scan
        dst_off = y * width * 3
        if bpp == 3:
            out[dst_off : dst_off + width * 3] = scan
        else:
            for x in range(width):
                s_idx = x * 4
                d_idx = dst_off + x * 3
                out[d_idx : d_idx + 3] = scan[s_idx : s_idx + 3]
    return width, height, bytes(out)


def _png_diff_ratio(prev_path: Path, cur_path: Path) -> float | None:
    """Return fraction of sampled RGB pixels that differ beyond channel noise, or None if incompatible."""
    a = _decode_png_rgb(prev_path)
    b = _decode_png_rgb(cur_path)
    if a is None or b is None or a[0] != b[0] or a[1] != b[1]:
        return None
    buf_a, buf_b = a[2], b[2]
    total_px = a[0] * a[1]
    if total_px == 0:
        return 0.0
    step = max(1, total_px // 20000)
    changed = 0
    sampled = 0
    for px in range(0, total_px, step):
        sampled += 1
        off = px * 3
        if (
            abs(buf_a[off] - buf_b[off]) > 12
            or abs(buf_a[off + 1] - buf_b[off + 1]) > 12
            or abs(buf_a[off + 2] - buf_b[off + 2]) > 12
        ):
            changed += 1
    return changed / max(1, sampled)


def _png_chunk(tag: bytes, payload: bytes) -> bytes:
    crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
    return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", crc)


def _write_png_diff_image(prev_path: Path, cur_path: Path, out_path: Path) -> bool:
    """Write a stdlib RGB PNG highlighting pixels changed between `prev_path` and `cur_path`."""
    a = _decode_png_rgb(prev_path)
    b = _decode_png_rgb(cur_path)
    if a is None or b is None or a[0] != b[0] or a[1] != b[1]:
        return False
    width, height, buf_a = a
    buf_b = b[2]
    if width <= 0 or height <= 0:
        return False

    stride = width * 3
    raw_rows = bytearray()
    for y in range(height):
        raw_rows.append(0)  # filter type 0
        row_start = y * stride
        for x in range(width):
            off = row_start + x * 3
            changed = (
                abs(buf_a[off] - buf_b[off]) > 12
                or abs(buf_a[off + 1] - buf_b[off + 1]) > 12
                or abs(buf_a[off + 2] - buf_b[off + 2]) > 12
            )
            if changed:
                raw_rows.extend((240, 48, 48))
            else:
                raw_rows.extend((buf_b[off] >> 1, buf_b[off + 1] >> 1, buf_b[off + 2] >> 1))

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    png_bytes = (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", zlib.compress(bytes(raw_rows), level=6))
        + _png_chunk(b"IEND", b"")
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(png_bytes)
    return True


def _route_slug(route: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9]+", "_", route.strip("/")).strip("_")
    return slug or "root"


def _check_api_responses_for_findings(
    api_responses: list[Any],
    *,
    ui_cfg: UiConfig,
    probe_name: str,
    target_sha: str,
    findings: list[Finding],
) -> int:
    """Audit observed same-origin JSON API keys for sensitive leaks and schema contract drift."""
    for api_rec in api_responses:
        leaked = sorted({k for k in api_rec.all_keys if k.lower() in _SENSITIVE_API_KEYS})
        if leaked:
            fp_leak = make_fingerprint(probe_name, "ui_api_sensitive_leak", api_rec.path, ",".join(leaked))
            if not any(f.fingerprint == fp_leak for f in findings):
                findings.append(
                    Finding(
                        fingerprint=fp_leak,
                        probe=probe_name,
                        category="security",
                        severity="high",
                        title=f"Sensitive API payload key(s) exposed by {api_rec.path}",
                        path=api_rec.path,
                        rule_id="ui_api_sensitive_leak",
                        evidence=[
                            Evidence(
                                kind="command_output",
                                detail=f"Response keys contain sensitive fields: {leaked}",
                            )
                        ],
                        status="proven",
                        sources=[probe_name],
                        target_sha=target_sha,
                    )
                )

    for contract in ui_cfg.api_contracts:
        for api_rec in api_responses:
            if api_rec.status >= 400 or not api_rec.path.startswith(contract.path_prefix):
                continue
            present_all = set(api_rec.all_keys)
            missing_req = [k for k in contract.required_keys if k not in present_all]
            present_forb = [k for k in contract.forbidden_keys if k in present_all]
            if missing_req or present_forb:
                fp_drift = make_fingerprint(probe_name, "ui_api_contract_drift", api_rec.path, contract.path_prefix)
                if not any(f.fingerprint == fp_drift for f in findings):
                    findings.append(
                        Finding(
                            fingerprint=fp_drift,
                            probe=probe_name,
                            category="bug",
                            severity="high",
                            title=f"API schema drift detected on {api_rec.path}",
                            path=api_rec.path,
                            rule_id="ui_api_contract_drift",
                            evidence=[
                                Evidence(
                                    kind="command_output",
                                    detail=f"missing_required={missing_req}, forbidden_present={present_forb}",
                                )
                            ],
                            status="proven",
                            sources=[probe_name],
                            target_sha=target_sha,
                        )
                    )
    return len(api_responses)


def _run_rbac_and_chaos_checks(
    session: BrowserSession,
    *,
    base_url: str,
    ui_cfg: UiConfig,
    ui_run_dir: Path,
    vp: UiViewportConfig,
    routes: list[str],
    target_sha: str,
    probe_name: str,
    findings: list[Finding],
    fm: FeatureMap | None = None,
) -> tuple[int, int, int]:
    """Run multi-role RBAC storage_state checks, post-login API/FeatureMap extension, and HTTP 503 Chaos UX."""
    rbac_checked = 0
    chaos_checked = 0
    auth_api_observed = 0
    nav_timeout = int(ui_cfg.navigation_timeout_ms)

    for role_cfg in ui_cfg.auth_roles:
        login_rt = role_cfg.login_route if role_cfg.login_route.startswith("/") else f"/{role_cfg.login_route}"
        state_path = ui_run_dir / f"auth_{role_cfg.name}.json"

        # 1) Authenticate once and save local storage_state
        auth_ready = False
        with session.open_page(vp) as mp_auth:
            try:
                mp_auth.page.goto(f"{base_url}{login_rt}", wait_until="domcontentloaded", timeout=nav_timeout)
                for field_name, val in role_cfg.credentials.items():
                    loc = mp_auth.page.locator(
                        f'input[name="{field_name}"], input[id="{field_name}"], input[type="{field_name}"]'
                    ).first
                    if loc.count() > 0:
                        loc.fill(str(val), timeout=3000)
                sub = mp_auth.page.locator('button[type="submit"], input[type="submit"], button').first
                if sub.count() > 0:
                    sub.click(timeout=5000)
                    mp_auth.page.wait_for_load_state("domcontentloaded", timeout=nav_timeout)
                mp_auth.context.storage_state(path=str(state_path))
                auth_ready = state_path.is_file()
            except Exception:
                auth_ready = False

        # 2) Probe every protected route anonymously first (expect 401/403 or redirect to login_route)
        for raw_rt in role_cfg.protected_routes:
            prot_rt = raw_rt if raw_rt.startswith("/") else f"/{raw_rt}"
            rbac_checked += 1
            with session.open_page(vp) as mp_anon:
                try:
                    resp = mp_anon.page.goto(f"{base_url}{prot_rt}", wait_until="domcontentloaded", timeout=nav_timeout)
                    status = int(resp.status) if resp is not None else 0
                    landed_path = (urlparse(mp_anon.page.url).path or "/").rstrip("/")
                    if status == 200 and landed_path == prot_rt.rstrip("/"):
                        findings.append(
                            Finding(
                                fingerprint=make_fingerprint(probe_name, "ui_rbac_bypass", prot_rt, role_cfg.name),
                                probe=probe_name,
                                category="security",
                                severity="high",
                                title=f"Protected route {prot_rt} accessible anonymously (expected login via {login_rt})",
                                path=prot_rt,
                                rule_id="ui_rbac_bypass",
                                evidence=[
                                    Evidence(
                                        kind="command_output",
                                        detail=f"Anonymous GET {prot_rt} returned HTTP 200 without redirecting to {login_rt}",
                                    )
                                ],
                                status="proven",
                                sources=[probe_name],
                                target_sha=target_sha,
                            )
                        )
                except Exception:
                    pass

            if auth_ready:
                with session.open_page(vp, storage_state=state_path) as mp_role:
                    try:
                        resp_r = mp_role.page.goto(
                            f"{base_url}{prot_rt}", wait_until="domcontentloaded", timeout=nav_timeout
                        )
                        try:
                            mp_role.page.wait_for_load_state("networkidle", timeout=min(nav_timeout, 1500))
                        except Exception:
                            mp_role.page.wait_for_timeout(150)
                        st_r = int(resp_r.status) if resp_r is not None else 0
                        landed_r = (urlparse(mp_role.page.url).path or "/").rstrip("/")
                        bounced = landed_r == login_rt.rstrip("/") and prot_rt.rstrip("/") != login_rt.rstrip("/")
                        if st_r >= 400 or bounced:
                            findings.append(
                                Finding(
                                    fingerprint=make_fingerprint(probe_name, "ui_auth_login_failed", prot_rt, role_cfg.name),
                                    probe=probe_name,
                                    category="ui_defect",
                                    severity="high",
                                    title=f"Authenticated role '{role_cfg.name}' failed to access {prot_rt} (status={st_r})",
                                    path=prot_rt,
                                    rule_id="ui_auth_login_failed",
                                    evidence=[
                                        Evidence(
                                            kind="command_output",
                                            detail=f"Authenticated storage_state landed on {landed_r} HTTP {st_r}",
                                        )
                                    ],
                                    status="proven",
                                    sources=[probe_name],
                                    target_sha=target_sha,
                                )
                            )
                        else:
                            auth_api_observed += _check_api_responses_for_findings(
                                mp_role.telemetry.api_responses,
                                ui_cfg=ui_cfg,
                                probe_name=probe_name,
                                target_sha=target_sha,
                                findings=findings,
                            )
                            if fm is not None:
                                auth_snap = capture_aria_snapshot(mp_role.page)
                                auth_sid = f"{_route_slug(auth_snap.route)}_{auth_snap.aria_signature[:6]}"
                                precond = f"auth:{role_cfg.name}"
                                existing_st = next((s for s in fm.states if s.id == auth_sid), None)
                                if existing_st is None:
                                    fm.states.append(
                                        UiStateNode(
                                            id=auth_sid,
                                            route=auth_snap.route,
                                            aria_signature=auth_snap.aria_signature,
                                            title=auth_snap.title,
                                            preconditions=[precond],
                                            form_fields=list(auth_snap.form_fields),
                                            interactive_controls=[n.name or n.ref for n in auth_snap.nodes[:20]],
                                        )
                                    )
                                elif precond not in existing_st.preconditions:
                                    existing_st.preconditions.append(precond)
                                from_sid = next(
                                    (s.id for s in fm.states if s.route.rstrip("/") == login_rt.rstrip("/")),
                                    fm.states[0].id if fm.states else auth_sid,
                                )
                                edge_trig = f"{precond}:{prot_rt}"
                                if not any(
                                    e.from_state == from_sid and e.to_state == auth_sid and e.trigger == edge_trig
                                    for e in fm.edges
                                ):
                                    fm.edges.append(
                                        UiTransitionEdge(
                                            id=f"e_{len(fm.edges) + 1}",
                                            from_state=from_sid,
                                            to_state=auth_sid,
                                            trigger=edge_trig,
                                            outcome_kind="auth_or_permission",
                                            status="verified",
                                        )
                                    )
                    except Exception:
                        pass

    if ui_cfg.chaos_fault_api:
        for route in routes:
            chaos_checked += 1
            with session.open_page(vp, fault_api_prefix="/api/") as mp_chaos:
                try:
                    mp_chaos.page.goto(f"{base_url}{route}", wait_until="domcontentloaded", timeout=nav_timeout)
                    mp_chaos.page.wait_for_timeout(250)
                    root_len = mp_chaos.page.evaluate(
                        "() => document.body ? (document.body.innerText || '').trim().length : 0"
                    )
                    if mp_chaos.telemetry.page_errors or int(root_len or 0) == 0:
                        detail = (
                            "; ".join(mp_chaos.telemetry.page_errors[:3])
                            if mp_chaos.telemetry.page_errors
                            else "Blank screen rendered under /api/* HTTP 503 outage"
                        )
                        findings.append(
                            Finding(
                                fingerprint=make_fingerprint(probe_name, "ui_chaos_crash", route, vp.name),
                                probe=probe_name,
                                category="ui_defect",
                                severity="high",
                                title=f"Chaos HTTP 503 outage crashed/blanked UI on {route}",
                                path=route,
                                rule_id="ui_chaos_crash",
                                evidence=[Evidence(kind="command_output", detail=detail)],
                                status="proven",
                                sources=[probe_name],
                                target_sha=target_sha,
                            )
                        )
                except Exception:
                    pass

    return rbac_checked, chaos_checked, auth_api_observed


class UiSmokeProbe:
    """Deterministic multi-viewport UI/UX health probe (zero LLM cost)."""

    name = "ui_smoke"

    def run(self, ctx: ProbeContext) -> ProbeOutcome:
        ui_cfg = ctx.profile.ui
        if not ui_cfg.start_cmd and not ui_cfg.base_url:
            return ProbeOutcome(
                probe=self.name,
                status="skipped_by_policy",
                findings=[],
                summary={"reason": "no_ui_server_configured"},
            )

        ok, reason = check_playwright_available()
        if not ok:
            return ProbeOutcome(
                probe=self.name,
                status="tool_unavailable",
                findings=[],
                summary={"reason": reason},
            )

        findings: list[Finding] = []
        routes: list[str] = []
        seen_routes: set[str] = set()
        for rt in ui_cfg.routes:
            clean = rt if rt.startswith("/") else f"/{rt}"
            if clean not in seen_routes:
                seen_routes.add(clean)
                routes.append(clean)

        static_seeds = mine_static_ui_seeds(Path(ctx.profile.repo), rev=ctx.target_sha)
        existing_fm = load_feature_map(ctx.profile.name)
        first_vp: UiViewportConfig = (
            ui_cfg.viewports[0] if ui_cfg.viewports else UiViewportConfig(name="desktop", width=1440, height=900)
        )

        ui_run_dir = get_target_dir(ctx.profile.name) / "runs" / ctx.run_id / "ui"
        ui_run_dir.mkdir(parents=True, exist_ok=True)
        visual_diffs = 0
        swept = 0
        cls_max = 0.0
        captured_screenshots: list[dict[str, str]] = []
        visual_diff_artifacts: list[dict[str, Any]] = []
        api_responses_observed = 0
        ui_smells_found = 0

        with SandboxAppServer(ctx.profile, ctx.exec_dir) as base_url:
            with BrowserSession(
                base_url,
                allow_non_loopback=ui_cfg.allow_non_loopback,
                ignore_console_patterns=ui_cfg.ignore_console_patterns,
            ) as session:
                if ui_cfg.warmup_routes:
                    warm_timeout = max(int(ui_cfg.navigation_timeout_ms) * 2, 30000)
                    for wrt in ui_cfg.warmup_routes:
                        w_clean = wrt if wrt.startswith("/") else f"/{wrt}"
                        with session.open_page(first_vp) as mp_warm:
                            try:
                                mp_warm.page.goto(f"{base_url}{w_clean}", wait_until="domcontentloaded", timeout=warm_timeout)
                            except Exception:
                                pass
                seed_routes = list(dict.fromkeys([*routes, *(static_seeds.get("routes") or [])]))[:20]
                fm = crawl_feature_map(
                    session,
                    target=ctx.profile.name,
                    seed_routes=seed_routes,
                    max_states=ui_cfg.max_crawl_states,
                    existing=existing_fm,
                    viewport=first_vp,
                    fixture_dir=ui_run_dir / "fixtures",
                )
                save_feature_map(fm)
                cov = compute_coverage(fm)
                ctx.store.record_ui_coverage(
                    run_id=ctx.run_id,
                    sha=ctx.target_sha,
                    total_states=cov.total_states,
                    total_edges=cov.total_edges,
                    verified_edges=cov.verified_edges,
                    failed_edges=cov.failed_edges,
                    regressed_edges=cov.regressed_edges,
                    state_coverage=cov.state_coverage,
                    edge_coverage=cov.edge_coverage,
                )

                if ctx.diff_only:
                    diff_rng = ctx.diff_range or "HEAD~1..HEAD"
                    dproc = subprocess.run(
                        ["git", "-C", str(ctx.exec_dir), "diff", "--name-only", diff_rng],
                        cwd=str(ctx.exec_dir.parent),
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    if dproc.returncode == 0:
                        changed = [ln.strip() for ln in dproc.stdout.splitlines() if ln.strip()]
                        impacted = select_impacted_routes(fm, changed, Path(ctx.profile.repo), rev=ctx.target_sha)
                        routes = [rt for rt in routes if rt in impacted] or impacted

                for edge in fm.edges:
                    if edge.status == "regressed":
                        findings.append(
                            Finding(
                                fingerprint=make_fingerprint(self.name, "ui_transition_regressed", edge.from_state, edge.trigger),
                                probe=self.name,
                                category="regression",
                                severity="high",
                                title=f"UI transition regressed: {edge.from_state} -> {edge.to_state} ({edge.trigger})",
                                rule_id="ui_transition_regressed",
                                evidence=[
                                    Evidence(
                                        kind="command_output",
                                        detail=f"Previously verified transition '{edge.trigger}' ({edge.outcome_kind}) regressed.",
                                    )
                                ],
                                status="proven",
                                sources=[self.name],
                                target_sha=ctx.target_sha,
                            )
                        )

                for route in routes:
                    for vp_idx, vp in enumerate(ui_cfg.viewports):
                        swept += 1
                        url = f"{base_url}{route}"
                        with session.open_page(vp) as mp:
                            nav_timeout = int(ui_cfg.navigation_timeout_ms)
                            try:
                                if ui_cfg.wait_until == "networkidle":
                                    try:
                                        mp.page.goto(url, wait_until="networkidle", timeout=nav_timeout)
                                    except Exception:
                                        mp.page.goto(url, wait_until="domcontentloaded", timeout=nav_timeout)
                                else:
                                    mp.page.goto(url, wait_until=ui_cfg.wait_until, timeout=nav_timeout)
                            except Exception as nav_exc:
                                findings.append(
                                    Finding(
                                        fingerprint=make_fingerprint(self.name, "ui_navigation_timeout", route, vp.name),
                                        probe=self.name,
                                        category="ui_defect",
                                        severity="high",
                                        title=f"Navigation failed/timed out on {route} [{vp.name}]",
                                        path=route,
                                        rule_id="ui_navigation_timeout",
                                        evidence=[Evidence(kind="command_output", detail=str(nav_exc)[:400])],
                                        status="proven",
                                        sources=[self.name],
                                        target_sha=ctx.target_sha,
                                    )
                                )
                                continue

                            audit: dict[str, Any] = mp.page.evaluate(_LAYOUT_A11Y_JS)
                            smell_audit: dict[str, Any] | None = (
                                mp.page.evaluate(UI_SMELL_AUDIT_JS)
                                if ui_cfg.check_ui_smells and vp_idx == 0
                                else None
                            )
                            shot_path = ui_run_dir / f"{_route_slug(route)}_{vp.name}.png"
                            mask_locs = [mp.page.locator(sel) for sel in ui_cfg.mask_selectors if sel.strip()]
                            shot_kwargs: dict[str, Any] = {
                                "path": str(shot_path),
                                "type": "png",
                                "full_page": False,
                            }
                            if mask_locs:
                                shot_kwargs["mask"] = mask_locs
                            shot_bytes = mp.page.screenshot(**shot_kwargs)
                            pixel_hash = hashlib.sha256(shot_bytes).hexdigest()[:16]
                            captured_screenshots.append(
                                {
                                    "route": route,
                                    "viewport": vp.name,
                                    "path": str(shot_path),
                                    "pixel_sha256_16": pixel_hash,
                                }
                            )

                            prev_base = ctx.store.last_ui_baseline(route, vp.name)
                            regressed = False
                            if (
                                prev_base is not None
                                and prev_base["sha"] != ctx.target_sha
                                and prev_base["pixel_sha256_16"] != pixel_hash
                            ):
                                diff_ratio = _png_diff_ratio(Path(prev_base["screenshot_path"]), shot_path)
                                if diff_ratio is not None and diff_ratio > ui_cfg.visual_diff_threshold:
                                    regressed = True
                                    visual_diffs += 1
                                    diff_path = ui_run_dir / f"diff_{_route_slug(route)}_{vp.name}.png"
                                    diff_ok = _write_png_diff_image(Path(prev_base["screenshot_path"]), shot_path, diff_path)
                                    visual_diff_artifacts.append(
                                        {
                                            "route": route,
                                            "viewport": vp.name,
                                            "baseline": str(prev_base["screenshot_path"]),
                                            "current": str(shot_path),
                                            "diff": str(diff_path) if diff_ok else "",
                                            "diff_ratio": round(diff_ratio, 4),
                                        }
                                    )
                                    findings.append(
                                        Finding(
                                            fingerprint=make_fingerprint(self.name, "ui_visual_regression", route, vp.name),
                                            probe=self.name,
                                            category="ui_defect",
                                            severity="medium",
                                            title=f"Visual regression on {route} [{vp.name}]: {diff_ratio:.1%} pixels changed",
                                            path=route,
                                            rule_id="ui_visual_regression",
                                            evidence=[
                                                Evidence(
                                                    kind="command_output",
                                                    detail=(
                                                        f"Baseline SHA {prev_base['sha'][:12]} vs {ctx.target_sha[:12]} "
                                                        f"diff={diff_ratio:.3f}"
                                                        + (f" diff_png={diff_path}" if diff_ok else "")
                                                    ),
                                                )
                                            ],
                                            status="proven",
                                            sources=[self.name],
                                            target_sha=ctx.target_sha,
                                        )
                                    )
                            if not regressed:
                                ctx.store.record_ui_baseline(
                                    sha=ctx.target_sha,
                                    route=route,
                                    viewport=vp.name,
                                    screenshot_path=str(shot_path),
                                    pixel_sha256_16=pixel_hash,
                                )

                            def _emit(rule: str, sev: Severity, title: str, detail: str) -> None:
                                findings.append(
                                    Finding(
                                        fingerprint=make_fingerprint(self.name, rule, route, vp.name),
                                        probe=self.name,
                                        category="ui_defect",
                                        severity=sev,
                                        title=title,
                                        path=route,
                                        rule_id=rule,
                                        evidence=[Evidence(kind="command_output", detail=detail)],
                                        status="proven",
                                        sources=[self.name],
                                        target_sha=ctx.target_sha,
                                    )
                                )

                            if mp.telemetry.page_errors:
                                _emit(
                                    "ui_page_error",
                                    "high",
                                    f"Uncaught pageerror on {route} [{vp.name}]",
                                    "; ".join(mp.telemetry.page_errors[:3]),
                                )
                            if mp.telemetry.console_errors:
                                _emit(
                                    "ui_console_error",
                                    "high",
                                    f"Console error on {route} [{vp.name}]",
                                    "; ".join(c.text for c in mp.telemetry.console_errors[:3]),
                                )
                            if mp.telemetry.network_failures:
                                _emit(
                                    "ui_network_error",
                                    "high",
                                    f"Loopback HTTP/network failure on {route} [{vp.name}]",
                                    "; ".join(f"{nf.method} {nf.url} -> {nf.reason}" for nf in mp.telemetry.network_failures[:3]),
                                )
                            if mp.telemetry.ws_errors:
                                _emit(
                                    "ui_websocket_error",
                                    "high",
                                    f"WebSocket error on {route} [{vp.name}]",
                                    "; ".join(mp.telemetry.ws_errors[:3]),
                                )
                            if audit.get("brokenImages"):
                                _emit(
                                    "ui_broken_image",
                                    "medium",
                                    f"Broken image(s) on {route} [{vp.name}]",
                                    ", ".join(audit["brokenImages"]),
                                )
                            if int(audit.get("horizontalOverflow") or 0) > 2:
                                _emit(
                                    "ui_horizontal_overflow",
                                    "medium",
                                    f"Horizontal layout overflow (+{audit['horizontalOverflow']}px) on {route} [{vp.name}]",
                                    f"scrollWidth exceeds clientWidth by {audit['horizontalOverflow']}px",
                                )
                            if audit.get("occludedControls"):
                                _emit(
                                    "ui_element_occluded",
                                    "high",
                                    f"Occluded interactive control on {route} [{vp.name}]",
                                    "; ".join(audit["occludedControls"]),
                                )
                            if audit.get("missingLabels"):
                                _emit(
                                    "ui_missing_label",
                                    "medium",
                                    f"Form input missing accessible label on {route} [{vp.name}]",
                                    ", ".join(audit["missingLabels"]),
                                )
                            if audit.get("keyboardUnreachable"):
                                _emit(
                                    "ui_keyboard_unreachable",
                                    "low",
                                    f"Clickable non-semantic control without role/tabindex on {route} [{vp.name}]",
                                    ", ".join(audit["keyboardUnreachable"]),
                                )
                            if audit.get("lowContrast"):
                                _emit(
                                    "ui_a11y_contrast",
                                    "medium",
                                    f"Low text contrast (WCAG 2.1) on {route} [{vp.name}]",
                                    "; ".join(audit["lowContrast"]),
                                )
                            if int(audit.get("focusableCount") or 0) >= 2:
                                try:
                                    mp.page.keyboard.press("Tab")
                                    mp.page.keyboard.press("Tab")
                                    active_tag = str(
                                        mp.page.evaluate(
                                            "() => document.activeElement ? document.activeElement.tagName : 'BODY'"
                                        )
                                        or "BODY"
                                    ).upper()
                                    if active_tag in {"BODY", "HTML"}:
                                        _emit(
                                            "ui_a11y_keyboard_trap",
                                            "medium",
                                            f"Keyboard Tab navigation fails to focus controls on {route} [{vp.name}]",
                                            f"document.activeElement remained {active_tag} after pressing Tab twice",
                                        )
                                except Exception:
                                    pass
                            cls_val = float(audit.get("cls") or 0.0)
                            cls_max = max(cls_max, cls_val)
                            if cls_val > 0.25:
                                _emit(
                                    "ui_perf_regression",
                                    "medium",
                                    f"High Cumulative Layout Shift (CLS={cls_val:.3f}) on {route} [{vp.name}]",
                                    f"CLS={cls_val:.4f} exceeds 0.25 threshold",
                                )
                            if int(audit.get("visibleDialogs") or 0) > 0:
                                mp.page.keyboard.press("Escape")
                                mp.page.wait_for_timeout(100)
                                rem = int(
                                    mp.page.evaluate(
                                        "() => Array.from(document.querySelectorAll('[role=\"dialog\"]'))"
                                        ".filter((el) => { const st = window.getComputedStyle(el); "
                                        "const r = el.getBoundingClientRect(); "
                                        "return st.display !== 'none' && st.visibility !== 'hidden' && r.width > 0; }).length"
                                    )
                                    or 0
                                )
                                if rem > 0:
                                    _emit(
                                        "ui_modal_focus_trap",
                                        "medium",
                                        f"Open modal dialog ignores Escape key on {route} [{vp.name}]",
                                        f"{rem} visible [role='dialog'] element(s) remained open after pressing Escape",
                                    )
                            if ui_cfg.verify_reload_persistence:
                                rel_ok, rel_reason = verify_reload_persistence(mp.page, expected_route=route)
                                if not rel_ok:
                                    _emit(
                                        "ui_reload_regression",
                                        "medium",
                                        f"Page state did not persist across reload on {route} [{vp.name}]",
                                        rel_reason,
                                    )
                            if smell_audit is not None:
                                for sf in evaluate_ui_smell_audit(smell_audit, route=route, viewport=vp.name):
                                    _emit(sf.rule_id, sf.severity, sf.title, sf.detail)
                                    ui_smells_found += 1

                            api_responses_observed += _check_api_responses_for_findings(
                                mp.telemetry.api_responses,
                                ui_cfg=ui_cfg,
                                probe_name=self.name,
                                target_sha=ctx.target_sha,
                                findings=findings,
                            )

                            if ui_cfg.check_security_headers and route in mp.telemetry.document_headers:
                                hdrs = mp.telemetry.document_headers[route]
                                missing_hdrs: list[str] = []
                                csp_val = hdrs.get("content-security-policy", "")
                                if not csp_val:
                                    missing_hdrs.append("Content-Security-Policy")
                                if hdrs.get("x-content-type-options", "").lower() != "nosniff":
                                    missing_hdrs.append("X-Content-Type-Options: nosniff")
                                if "x-frame-options" not in hdrs and "frame-ancestors" not in csp_val.lower():
                                    missing_hdrs.append("X-Frame-Options")
                                if missing_hdrs:
                                    findings.append(
                                        Finding(
                                            fingerprint=make_fingerprint(self.name, "ui_security_header", route, vp.name),
                                            probe=self.name,
                                            category="security",
                                            severity="medium",
                                            title=f"Missing HTTP security headers on {route} [{vp.name}]",
                                            path=route,
                                            rule_id="ui_security_header",
                                            evidence=[
                                                Evidence(
                                                    kind="command_output",
                                                    detail=f"Missing header(s): {', '.join(missing_hdrs)}",
                                                )
                                            ],
                                            status="proven",
                                            sources=[self.name],
                                            target_sha=ctx.target_sha,
                                        )
                                    )

                rbac_checked, chaos_checked, auth_api_observed = _run_rbac_and_chaos_checks(
                    session,
                    base_url=base_url,
                    ui_cfg=ui_cfg,
                    ui_run_dir=ui_run_dir,
                    vp=first_vp,
                    routes=routes,
                    target_sha=ctx.target_sha,
                    probe_name=self.name,
                    findings=findings,
                    fm=fm,
                )
                api_responses_observed += auth_api_observed
                if auth_api_observed or ui_cfg.auth_roles:
                    save_feature_map(fm)
                    cov = compute_coverage(fm)

        return ProbeOutcome(
            probe=self.name,
            status="ok",
            findings=findings,
            summary={
                "routes_swept": len(routes),
                "viewport_checks": swept,
                "visual_regressions": visual_diffs,
                "cls_max": round(cls_max, 4),
                "rbac_checked": rbac_checked,
                "chaos_checked": chaos_checked,
                "api_responses_observed": api_responses_observed,
                "ui_smells_found": ui_smells_found,
                "feature_map_states": cov.total_states,
                "feature_map_edges": cov.total_edges,
                "regressed_edges": cov.regressed_edges,
                "diff_only_routes": routes if ctx.diff_only else [],
                "captured_screenshots": captured_screenshots,
                "visual_diff_artifacts": visual_diff_artifacts,
            },
        )
