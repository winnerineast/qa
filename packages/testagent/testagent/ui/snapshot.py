"""Compact interactive ARIA snapshotter with privacy redaction for UI/UX probes."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
from typing import Any
from urllib.parse import urlparse

from testagent.contracts import Tier, UiFormFieldSchema
from testagent.privacy.pipeline import FilterPipeline

_ARIA_WALK_JS = """
(maxNodes) => {
  const INTERACTIVE_SEL = [
    'a[href]', 'button', 'input', 'textarea', 'select',
    '[role="button"]', '[role="link"]', '[role="textbox"]', '[role="checkbox"]',
    '[role="radio"]', '[role="combobox"]', '[role="tab"]', '[role="menuitem"]',
    '[role="dialog"]', '[role="alert"]', '[role="navigation"]', '[role="main"]',
    '[contenteditable="true"]', '[draggable="true"]',
    'h1', 'h2', 'h3', 'form'
  ].join(', ');

  const isVisible = (el) => {
    const style = window.getComputedStyle(el);
    if (!style || style.display === 'none' || style.visibility === 'hidden' || parseFloat(style.opacity || '1') === 0) {
      return false;
    }
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };

  const getLabelText = (el) => {
    const doc = el.ownerDocument || document;
    const rootNode = typeof el.getRootNode === 'function' ? el.getRootNode() : doc;
    const aria = el.getAttribute('aria-label');
    if (aria) return aria.trim();
    const lid = el.getAttribute('aria-labelledby');
    if (lid) {
      const target = (rootNode.getElementById ? rootNode.getElementById(lid) : null) || doc.getElementById(lid);
      if (target && target.innerText) return target.innerText.trim();
    }
    if (el.id) {
      const lbl = (rootNode.querySelector ? rootNode.querySelector(`label[for="${CSS.escape(el.id)}"]`) : null)
        || doc.querySelector(`label[for="${CSS.escape(el.id)}"]`);
      if (lbl && lbl.innerText) return lbl.innerText.trim();
    }
    const parentLbl = el.closest('label');
    if (parentLbl && parentLbl.innerText) return parentLbl.innerText.trim();
    const ph = el.getAttribute('placeholder');
    if (ph) return ph.trim();
    const txt = (el.innerText || el.textContent || el.getAttribute('value') || '').trim();
    return txt.replace(/\\s+/g, ' ').slice(0, 120);
  };

  const inferRole = (el) => {
    const explicit = el.getAttribute('role');
    if (explicit) return explicit;
    if (el.isContentEditable) return 'textbox';
    const tag = el.tagName.toLowerCase();
    if (tag === 'a') return 'link';
    if (tag === 'button') return 'button';
    if (tag === 'select') return 'combobox';
    if (tag === 'textarea') return 'textbox';
    if (tag === 'input') {
      const tp = (el.getAttribute('type') || 'text').toLowerCase();
      if (tp === 'submit' || tp === 'button' || tp === 'reset') return 'button';
      if (tp === 'checkbox') return 'checkbox';
      if (tp === 'radio') return 'radio';
      return 'textbox';
    }
    if (tag === 'h1' || tag === 'h2' || tag === 'h3') return 'heading';
    if (tag === 'form') return 'form';
    return tag;
  };

  const collected = [];
  const seen = new Set();
  const collectFromRoot = (root) => {
    if (!root || !root.querySelectorAll) return;
    for (const el of Array.from(root.querySelectorAll('*'))) {
      if (typeof el.matches === 'function' && el.matches(INTERACTIVE_SEL) && !seen.has(el)) {
        seen.add(el);
        collected.push(el);
      }
      if (el.shadowRoot) {
        collectFromRoot(el.shadowRoot);
      }
      if (el.tagName && el.tagName.toLowerCase() === 'iframe') {
        try {
          if (el.contentDocument) collectFromRoot(el.contentDocument);
        } catch (_) {}
      }
    }
  };
  collectFromRoot(document);
  const nodes = [];
  let idx = 0;
  for (const el of collected) {
    if (!isVisible(el)) continue;
    idx += 1;
    if (nodes.length >= maxNodes) break;
    const ref = `e${idx}`;
    el.setAttribute('data-ta-ref', ref);
    const r = el.getBoundingClientRect();
    const tag = el.tagName.toLowerCase();
    const inputType = tag === 'input' ? ((el.getAttribute('type') || 'text').toLowerCase()) : '';
    let value = '';
    if (tag === 'input' || tag === 'textarea' || tag === 'select') {
      value = inputType === 'password' ? '[PASSWORD]' : String(el.value || '').slice(0, 120);
    } else if (el.isContentEditable) {
      value = String(el.innerText || el.textContent || '').trim().slice(0, 120);
    }
    const options = tag === 'select'
      ? Array.from(el.options || []).map((o) => (o.value || o.text || '').trim()).filter(Boolean).slice(0, 20)
      : [];
    nodes.push({
      ref,
      role: inferRole(el),
      tag,
      name: getLabelText(el),
      field_name: el.getAttribute('name') || el.getAttribute('id') || ref,
      value,
      input_type: inputType || (tag === 'select' ? 'select' : (tag === 'textarea' ? 'textarea' : '')),
      required: Boolean(el.required || el.getAttribute('aria-required') === 'true'),
      disabled: Boolean(el.disabled || el.getAttribute('aria-disabled') === 'true'),
      pattern: el.getAttribute('pattern') || null,
      min_value: el.getAttribute('min') || null,
      max_value: el.getAttribute('max') || null,
      accept: el.getAttribute('accept') || null,
      href: el.getAttribute('href') || '',
      options,
      bbox: [Math.round(r.x), Math.round(r.y), Math.round(r.width), Math.round(r.height)],
    });
  }
  const bodyText = (document.body ? (document.body.innerText || '') : '').replace(/\\s+/g, ' ').trim().slice(0, 1500);
  return {
    url: window.location.href,
    title: document.title || '',
    nodes,
    body_text: bodyText,
  };
}
"""


@dataclass(frozen=True)
class AriaNode:
    """Compact interactive or landmark DOM node extracted with deterministic handle `ref`."""

    ref: str
    role: str
    tag: str
    name: str
    field_name: str = ""
    value: str = ""
    input_type: str = ""
    required: bool = False
    disabled: bool = False
    pattern: str | None = None
    min_value: str | None = None
    max_value: str | None = None
    accept: str | None = None
    href: str = ""
    options: list[str] = field(default_factory=list)
    bbox: tuple[int, int, int, int] = (0, 0, 0, 0)


@dataclass(frozen=True)
class AriaSnapshot:
    """Compact page state representation combining ARIA controls, form schema, and signature."""

    url: str
    route: str
    title: str
    aria_signature: str
    nodes: list[AriaNode]
    text_summary: str
    form_fields: list[UiFormFieldSchema]

    def render_for_model(
        self,
        *,
        pipeline: FilterPipeline | None = None,
        tier: Tier = Tier.T0_LOCAL,
        endpoint_id: str | None = None,
        max_chars: int = 4000,
    ) -> str:
        """Render a concise ARIA tree string, filtered at `tier` when `pipeline` is supplied."""
        lines = [f"ROUTE: {self.route} | TITLE: {self.title or '(untitled)'} | SIG: {self.aria_signature}"]
        if self.text_summary:
            lines.append(f"PAGE_TEXT: {self.text_summary[:500]}")
        lines.append("CONTROLS:")
        for node in self.nodes:
            parts = [f"[ref={node.ref}]", node.role]
            if node.name:
                parts.append(f'"{node.name}"')
            if node.value:
                parts.append(f'value="{node.value}"')
            if node.required:
                parts.append("required")
            if node.disabled:
                parts.append("disabled")
            if node.href:
                parts.append(f'href="{node.href}"')
            if node.options:
                parts.append(f"options={node.options[:6]}")
            bx = ",".join(str(v) for v in node.bbox)
            parts.append(f"{{box: {bx}}}")
            lines.append("  " + " ".join(parts))

        rendered = "\n".join(lines)
        if len(rendered) > max_chars:
            rendered = rendered[: max_chars - 16].rstrip() + "\n...[truncated]"
        if pipeline is not None:
            rendered = pipeline.prepare_text(rendered, tier, endpoint_id=endpoint_id, kind="ui_dom_tree")
        return rendered


def capture_aria_snapshot(page: Any, *, max_nodes: int = 120) -> AriaSnapshot:
    """Inspect the active Playwright page and extract a compact AriaSnapshot."""
    raw = page.evaluate(_ARIA_WALK_JS, int(max_nodes))
    url = str(raw.get("url") or "")
    parsed = urlparse(url)
    route = parsed.path or "/"
    title = str(raw.get("title") or "").strip()
    body_text = str(raw.get("body_text") or "").strip()

    nodes: list[AriaNode] = []
    form_fields: list[UiFormFieldSchema] = []
    sig_parts: list[str] = [route, title]

    for item in raw.get("nodes") or []:
        bbox_raw = item.get("bbox") or [0, 0, 0, 0]
        bbox = (int(bbox_raw[0]), int(bbox_raw[1]), int(bbox_raw[2]), int(bbox_raw[3]))
        node = AriaNode(
            ref=str(item.get("ref") or ""),
            role=str(item.get("role") or ""),
            tag=str(item.get("tag") or ""),
            name=str(item.get("name") or ""),
            field_name=str(item.get("field_name") or ""),
            value=str(item.get("value") or ""),
            input_type=str(item.get("input_type") or ""),
            required=bool(item.get("required", False)),
            disabled=bool(item.get("disabled", False)),
            pattern=item.get("pattern"),
            min_value=item.get("min_value"),
            max_value=item.get("max_value"),
            accept=item.get("accept"),
            href=str(item.get("href") or ""),
            options=[str(o) for o in (item.get("options") or [])],
            bbox=bbox,
        )
        nodes.append(node)
        sig_parts.append(f"{node.role}:{node.tag}:{node.name}:{int(node.required)}")

        if node.tag in {"input", "textarea", "select"} and node.input_type not in {"submit", "button", "reset"}:
            form_fields.append(
                UiFormFieldSchema(
                    name=node.field_name or node.ref,
                    field_type=node.input_type or "text",
                    label=node.name,
                    required=node.required,
                    pattern=node.pattern,
                    min_value=node.min_value,
                    max_value=node.max_value,
                    options=list(node.options),
                    accept=node.accept,
                )
            )

    sig_digest = hashlib.sha256("\n".join(sig_parts).encode("utf-8")).hexdigest()[:12]
    return AriaSnapshot(
        url=url,
        route=route,
        title=title,
        aria_signature=sig_digest,
        nodes=nodes,
        text_summary=body_text,
        form_fields=form_fields,
    )
