"""Deterministic Playwright UI action executor and standalone repro compiler."""

from __future__ import annotations

import json
import os
from typing import Any, Literal, Sequence

from pydantic import BaseModel, ConfigDict

from testagent.contracts import UiTransitionEdge
from testagent.paths import get_repo_root
from testagent.ui.snapshot import AriaSnapshot, capture_aria_snapshot
from testagent.ui.test_data import SyntheticTestDataFactory, create_synthetic_upload_fixture


def build_ui_subprocess_env(base_url: str) -> dict[str, str]:
    """Build subprocess env vars exposing `TESTAGENT_UI_BASE_URL` and `testagent` package root."""
    repo_root = str(get_repo_root())
    prev_py = os.environ.get("PYTHONPATH", "")
    py_path = f"{repo_root}{os.pathsep}{prev_py}" if prev_py else repo_root
    return {"TESTAGENT_UI_BASE_URL": base_url, "PYTHONPATH": py_path}

UiActionName = Literal[
    "click",
    "dblclick",
    "fill",
    "type",
    "press",
    "select_option",
    "check",
    "hover",
    "scroll",
    "go_back",
    "reload",
    "assert_visible",
    "set_input_files",
    "drag_and_drop",
    "fill_richtext",
    "open_popup",
]

_PORTABLE_SELECTOR_JS = """
(ref) => {
  const findByRef = (root) => {
    if (!root || !root.querySelector) return null;
    const hit = root.querySelector(`[data-ta-ref="${CSS.escape(ref)}"]`);
    if (hit) return hit;
    for (const host of Array.from(root.querySelectorAll('*'))) {
      if (host.shadowRoot) {
        const sub = findByRef(host.shadowRoot);
        if (sub) return sub;
      }
      if (host.tagName && host.tagName.toLowerCase() === 'iframe') {
        try {
          if (host.contentDocument) {
            const sub = findByRef(host.contentDocument);
            if (sub) return sub;
          }
        } catch (_) {}
      }
    }
    return null;
  };
  const el = findByRef(document);
  if (!el) return null;
  if (el.id) return `#${CSS.escape(el.id)}`;
  const tag = el.tagName.toLowerCase();
  const name = el.getAttribute('name');
  if (name) return `${tag}[name="${name.replace(/"/g, '\\\\"')}"]`;
  const href = el.getAttribute('href');
  if (tag === 'a' && href) return `a[href="${href.replace(/"/g, '\\\\"')}"]`;
  const aria = el.getAttribute('aria-label');
  if (aria) return `${tag}[aria-label="${aria.replace(/"/g, '\\\\"')}"]`;
  const text = (el.innerText || el.textContent || '').trim().replace(/\\s+/g, ' ').slice(0, 60);
  if ((tag === 'button' || tag === 'a') && text) {
    return `${tag}:has-text(${JSON.stringify(text)})`;
  }
  const tp = el.getAttribute('type');
  if (tag === 'input' && tp) return `input[type="${tp}"]`;
  return tag;
}
"""


class UiActionStep(BaseModel):
    """Single deterministic UI interaction step."""

    model_config = ConfigDict(extra="forbid")

    action: UiActionName
    ref: str | None = None
    selector: str | None = None
    value: str = ""
    key: str = ""
    assertion_text: str = ""
    note: str = ""


def resolve_portable_selector(page: Any, step: UiActionStep, snapshot: AriaSnapshot | None = None) -> str | None:
    """Resolve a portable CSS/Playwright selector that works on fresh page loads without data-ta-ref."""
    if step.selector:
        return step.selector
    if not step.ref:
        return None
    try:
        sel = page.evaluate(_PORTABLE_SELECTOR_JS, step.ref)
        if isinstance(sel, str) and sel:
            return sel
    except Exception:
        pass
    if snapshot is not None:
        for node in snapshot.nodes:
            if node.ref == step.ref:
                if node.href and node.tag == "a":
                    return f'a[href="{node.href}"]'
                if node.field_name and node.tag in {"input", "textarea", "select"}:
                    return f'{node.tag}[name="{node.field_name}"]'
                if node.name and node.tag == "button":
                    return f"button:has-text({json.dumps(node.name)})"
    return f'[data-ta-ref="{step.ref}"]'


def execute_action_step(
    page: Any,
    step: UiActionStep,
    snapshot: AriaSnapshot | None = None,
) -> UiActionStep:
    """Execute `step` on `page` and return a copy stamped with its portable selector."""
    portable_sel = resolve_portable_selector(page, step, snapshot)
    loc = page.locator(portable_sel).first if portable_sel else None

    if step.action == "click":
        if loc is None:
            raise ValueError("click requires ref or selector")
        loc.click(timeout=5000)
    elif step.action == "dblclick":
        if loc is None:
            raise ValueError("dblclick requires ref or selector")
        loc.dblclick(timeout=5000)
    elif step.action == "fill":
        if loc is None:
            raise ValueError("fill requires ref or selector")
        loc.fill(step.value, timeout=5000)
    elif step.action == "type":
        if loc is None:
            raise ValueError("type requires ref or selector")
        loc.type(step.value, timeout=5000)
    elif step.action == "press":
        if loc is not None:
            loc.press(step.key or "Enter", timeout=5000)
        else:
            page.keyboard.press(step.key or "Enter")
    elif step.action == "select_option":
        if loc is None:
            raise ValueError("select_option requires ref or selector")
        loc.select_option(step.value, timeout=5000)
    elif step.action == "check":
        if loc is None:
            raise ValueError("check requires ref or selector")
        loc.check(timeout=5000)
    elif step.action == "hover":
        if loc is None:
            raise ValueError("hover requires ref or selector")
        loc.hover(timeout=5000)
    elif step.action == "scroll":
        dy = int(step.value) if step.value.lstrip("-").isdigit() else 400
        page.mouse.wheel(0, dy)
    elif step.action == "go_back":
        page.go_back(wait_until="domcontentloaded", timeout=5000)
    elif step.action == "reload":
        page.reload(wait_until="domcontentloaded", timeout=5000)
    elif step.action == "assert_visible":
        target_txt = step.assertion_text or step.value
        if loc is not None and not target_txt:
            loc.wait_for(state="visible", timeout=4000)
        elif target_txt:
            page.get_by_text(target_txt).first.wait_for(state="visible", timeout=4000)
    elif step.action == "set_input_files":
        if loc is None:
            raise ValueError("set_input_files requires ref or selector")
        loc.set_input_files(step.value, timeout=5000)
    elif step.action == "drag_and_drop":
        if loc is None or not step.value:
            raise ValueError("drag_and_drop requires source ref/selector and target selector in value")
        loc.drag_to(page.locator(step.value).first, timeout=5000)
    elif step.action == "fill_richtext":
        if loc is None:
            raise ValueError("fill_richtext requires ref or selector")
        loc.evaluate(
            "(el, txt) => { el.focus(); el.innerText = txt; el.dispatchEvent(new Event('input', {bubbles: true})); }",
            step.value,
        )
    elif step.action == "open_popup":
        if loc is None:
            raise ValueError("open_popup requires ref or selector")
        with page.expect_popup(timeout=5000) as pop_info:
            loc.click(timeout=5000)
        pop_page = pop_info.value
        try:
            pop_page.wait_for_load_state("domcontentloaded", timeout=5000)
            if step.assertion_text:
                pop_page.get_by_text(step.assertion_text).first.wait_for(state="visible", timeout=4000)
        finally:
            pop_page.close()

    try:
        page.wait_for_load_state("domcontentloaded", timeout=3000)
    except Exception:
        pass
    return step.model_copy(update={"selector": portable_sel})


def compile_playwright_repro_script(
    steps: Sequence[UiActionStep],
    *,
    start_route: str = "/",
    expected_text: str | None = None,
    forbidden_text: str | None = None,
    fail_on_console_error: bool = True,
    allow_non_loopback: bool = False,
    precondition_step_count: int = 0,
) -> str:
    """Compile a standalone deterministic pytest + Playwright repro test script."""
    clean_route = start_route if start_route.startswith("/") else f"/{start_route}"
    lines = [
        '"""Auto-generated deterministic Playwright UI/UX reproduction test."""',
        "from __future__ import annotations",
        "import os",
        "from testagent.ui import BrowserSession",
        "",
        "def test_repro_ui_bug() -> None:",
        '    base_url = os.environ["TESTAGENT_UI_BASE_URL"].rstrip("/")',
        f"    with BrowserSession(base_url, allow_non_loopback={allow_non_loopback!r}) as session:",
        "        with session.open_page() as mp:",
        f"            mp.page.goto(base_url + {json.dumps(clean_route)}, wait_until='domcontentloaded', timeout=10000)",
    ]
    for idx, step in enumerate(steps):
        sel_json = json.dumps(step.selector or "")
        if step.action == "click" and step.selector:
            lines.append(f"            mp.page.locator({sel_json}).first.click(timeout=5000)")
        elif step.action == "dblclick" and step.selector:
            lines.append(f"            mp.page.locator({sel_json}).first.dblclick(timeout=5000)")
        elif step.action == "fill" and step.selector:
            lines.append(f"            mp.page.locator({sel_json}).first.fill({json.dumps(step.value)}, timeout=5000)")
        elif step.action == "type" and step.selector:
            lines.append(f"            mp.page.locator({sel_json}).first.type({json.dumps(step.value)}, timeout=5000)")
        elif step.action == "press":
            key_json = json.dumps(step.key or "Enter")
            if step.selector:
                lines.append(f"            mp.page.locator({sel_json}).first.press({key_json}, timeout=5000)")
            else:
                lines.append(f"            mp.page.keyboard.press({key_json})")
        elif step.action == "select_option" and step.selector:
            lines.append(f"            mp.page.locator({sel_json}).first.select_option({json.dumps(step.value)}, timeout=5000)")
        elif step.action == "check" and step.selector:
            lines.append(f"            mp.page.locator({sel_json}).first.check(timeout=5000)")
        elif step.action == "hover" and step.selector:
            lines.append(f"            mp.page.locator({sel_json}).first.hover(timeout=5000)")
        elif step.action == "scroll":
            dy = int(step.value) if step.value.lstrip("-").isdigit() else 400
            lines.append(f"            mp.page.mouse.wheel(0, {dy})")
        elif step.action == "go_back":
            lines.append("            mp.page.go_back(wait_until='domcontentloaded', timeout=5000)")
        elif step.action == "reload":
            lines.append("            mp.page.reload(wait_until='domcontentloaded', timeout=5000)")
        elif step.action == "assert_visible":
            txt = step.assertion_text or step.value
            if txt:
                lines.append(f"            mp.page.get_by_text({json.dumps(txt)}).first.wait_for(state='visible', timeout=4000)")
            elif step.selector:
                lines.append(f"            mp.page.locator({sel_json}).first.wait_for(state='visible', timeout=4000)")
        elif step.action == "set_input_files" and step.selector:
            lines.append(f"            mp.page.locator({sel_json}).first.set_input_files({json.dumps(step.value)}, timeout=5000)")
        elif step.action == "drag_and_drop" and step.selector and step.value:
            lines.append(
                f"            mp.page.locator({sel_json}).first.drag_to(mp.page.locator({json.dumps(step.value)}).first, timeout=5000)"
            )
        elif step.action == "fill_richtext" and step.selector:
            lines.append(
                "            mp.page.locator("
                f"{sel_json}).first.evaluate(\"(el, t) => {{ el.focus(); el.innerText = t; "
                "el.dispatchEvent(new Event('input', {bubbles: true})); }}\", "
                f"{json.dumps(step.value)})"
            )
        elif step.action == "open_popup" and step.selector:
            lines.append("            with mp.page.expect_popup(timeout=5000) as _pop_info:")
            lines.append(f"                mp.page.locator({sel_json}).first.click(timeout=5000)")
            lines.append("            _pop = _pop_info.value")
            lines.append("            try:")
            lines.append("                _pop.wait_for_load_state('domcontentloaded', timeout=5000)")
            if step.assertion_text:
                lines.append(
                    f"                _pop.get_by_text({json.dumps(step.assertion_text)}).first.wait_for(state='visible', timeout=4000)"
                )
            lines.append("            finally:")
            lines.append("                _pop.close()")
        if precondition_step_count > 0 and idx == precondition_step_count - 1:
            lines.extend(
                [
                    "            try:",
                    "                mp.page.wait_for_load_state('domcontentloaded', timeout=3000)",
                    "            except Exception:",
                    "                pass",
                    "            mp.telemetry.page_errors.clear()",
                    "            mp.telemetry.console_errors.clear()",
                    "            mp.telemetry.network_failures.clear()",
                ]
            )

    lines.append("            try:")
    lines.append("                mp.page.wait_for_load_state('networkidle', timeout=3000)")
    lines.append("            except Exception:")
    lines.append("                pass")
    lines.append("            assert not mp.telemetry.page_errors, f'page_errors={mp.telemetry.page_errors}'")
    if fail_on_console_error:
        lines.append("            assert not mp.telemetry.console_errors, f'console_errors={mp.telemetry.console_errors}'")
    lines.append(
        "            server_5xx = [nf for nf in mp.telemetry.network_failures if nf.status is not None and nf.status >= 500]"
    )
    lines.append("            assert not server_5xx, f'server_5xx={server_5xx}'")
    if expected_text:
        lines.append(
            f"            mp.page.get_by_text({json.dumps(expected_text)}).first.wait_for(state='visible', timeout=4000)"
        )
    if forbidden_text:
        lines.append("            body_txt = mp.page.inner_text('body')")
        lines.append(f"            assert {json.dumps(forbidden_text)} not in body_txt")
    return "\n".join(lines) + "\n"


def replay_feature_map_path(
    page: Any,
    edges: Sequence[UiTransitionEdge],
    *,
    base_url: str,
    data_factory: SyntheticTestDataFactory,
) -> list[UiActionStep]:
    """Deterministically execute FeatureMap `edges` on `page`, returning portable executed steps."""
    steps_out: list[UiActionStep] = []
    for edge in edges:
        snap = capture_aria_snapshot(page)
        trig = edge.trigger
        if trig.startswith("navigate "):
            rel = trig[len("navigate ") :].strip()
            link = next((n for n in snap.nodes if n.tag == "a" and n.href == rel), None)
            if link is not None:
                steps_out.append(execute_action_step(page, UiActionStep(action="click", ref=link.ref, note=trig), snap))
            else:
                target = f"{base_url.rstrip('/')}{rel if rel.startswith('/') else '/' + rel}"
                page.goto(target, wait_until="domcontentloaded", timeout=8000)
        elif trig.startswith("submit_form:"):
            kind = trig.split(":", 1)[1].strip()
            payload = data_factory.build_form_payload(snap.form_fields, outcome_kind=kind)  # type: ignore[arg-type]
            for node in snap.nodes:
                if node.tag in {"input", "textarea", "select"} and node.input_type not in {"submit", "button", "reset"}:
                    if node.input_type == "file":
                        if data_factory.fixture_dir is not None:
                            fpath = str(create_synthetic_upload_fixture(data_factory.fixture_dir, accept=node.accept))
                            steps_out.append(
                                execute_action_step(
                                    page,
                                    UiActionStep(action="set_input_files", ref=node.ref, value=fpath, note=trig),
                                    snap,
                                )
                            )
                        continue
                    val = payload.get(node.field_name, "")
                    act = "select_option" if node.tag == "select" else ("check" if node.input_type in {"checkbox", "radio"} else "fill")
                    if act == "check" and val.lower() != "true":
                        continue
                    steps_out.append(execute_action_step(page, UiActionStep(action=act, ref=node.ref, value=val, note=trig), snap))  # type: ignore[arg-type]
            btn = next(
                (n for n in snap.nodes if (n.tag == "button" or n.input_type == "submit") and not n.disabled),
                None,
            )
            if btn is not None:
                steps_out.append(execute_action_step(page, UiActionStep(action="click", ref=btn.ref, note=trig), snap))
        elif trig.startswith("click:"):
            label = trig[len("click:") :].strip()
            btn = next(
                (n for n in snap.nodes if (n.name or n.ref).strip() == label and n.role in {"button", "tab", "menuitem", "link"}),
                None,
            )
            if btn is not None:
                steps_out.append(execute_action_step(page, UiActionStep(action="click", ref=btn.ref, note=trig), snap))
        elif trig.startswith("press:"):
            key_name = trig.split(":", 1)[1].strip() or "Escape"
            steps_out.append(execute_action_step(page, UiActionStep(action="press", key=key_name, note=trig), snap))
    return steps_out


def verify_reload_persistence(
    page: Any,
    *,
    expected_route: str | None = None,
    required_text: str | None = None,
) -> tuple[bool, str]:
    """Reload `page` and verify route/expected text persist without error."""
    from urllib.parse import urlparse

    try:
        page.reload(wait_until="domcontentloaded", timeout=8000)
        cur_route = urlparse(page.url).path or "/"
        if expected_route is not None and cur_route.rstrip("/") != expected_route.rstrip("/"):
            return False, f"route_changed:{expected_route}->{cur_route}"
        if required_text:
            body_txt = page.inner_text("body")
            if required_text not in body_txt:
                return False, f"missing_text_after_reload:{required_text}"
        return True, "ok"
    except Exception as exc:
        return False, f"reload_error:{type(exc).__name__}"
