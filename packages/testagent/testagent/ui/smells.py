"""Deterministic runtime DOM and computed-style evaluation for LLM UI smells."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from testagent.contracts import Severity

UI_SMELL_AUDIT_JS = """
() => {
  const vw = window.innerWidth || document.documentElement.clientWidth || 1440;

  const isVisible = (el) => {
    if (!el || !el.getBoundingClientRect) return false;
    const st = window.getComputedStyle(el);
    if (!st || st.display === 'none' || st.visibility === 'hidden' || parseFloat(st.opacity || '1') === 0) {
      return false;
    }
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };

  const cssTag = (el) => {
    const tag = el.tagName.toLowerCase();
    const idPart = el.id ? `#${el.id}` : '';
    const clsPart = typeof el.className === 'string' && el.className.trim()
      ? '.' + el.className.trim().split(/\\s+/).slice(0, 2).join('.')
      : '';
    return `${tag}${idPart}${clsPart}`;
  };

  const parseColor = (raw) => {
    if (!raw || raw === 'transparent') return null;
    const m = raw.match(/rgba?\\(\\s*(\\d+(?:\\.\\d+)?)\\s*,\\s*(\\d+(?:\\.\\d+)?)\\s*,\\s*(\\d+(?:\\.\\d+)?)(?:\\s*,\\s*(\\d+(?:\\.\\d+)?))?\\s*\\)/i);
    if (!m) return null;
    const a = m[4] === undefined ? 1.0 : parseFloat(m[4]);
    if (a <= 0.05) return null;
    return {
      r: parseFloat(m[1]),
      g: parseFloat(m[2]),
      b: parseFloat(m[3]),
      a,
    };
  };

  const isChromatic = (c, minDelta = 30) => {
    if (!c) return false;
    return (Math.max(c.r, c.g, c.b) - Math.min(c.r, c.g, c.b)) >= minDelta;
  };

  const isPurpleGradient = (bgImg) => {
    if (!bgImg || bgImg === 'none' || !bgImg.includes('gradient(')) return false;
    if (/\\b(?:purple|violet|indigo|fuchsia)\\b/i.test(bgImg)) return true;
    const matches = bgImg.matchAll(/rgba?\\(\\s*(\\d+)\\s*,\\s*(\\d+)\\s*,\\s*(\\d+)/gi);
    for (const m of matches) {
      const r = parseInt(m[1], 10);
      const g = parseInt(m[2], 10);
      const b = parseInt(m[3], 10);
      if (r >= 75 && b >= 140 && (b - g) >= 25 && r > g * 0.8) {
        return true;
      }
    }
    return false;
  };

  const eyebrowLabels = [];
  const contextLeakage = [];
  const fakeLiveBadges = [];
  const hypeCopy = [];
  const emojiControls = [];

  const eyebrowRe = /^\\s*(?:0[0-9]\\s*\\/\\/\\s*[A-Z][A-Z0-9 _-]{2,}|\\/\\/\\s*[A-Z][A-Z0-9 _-]{2,}(?:\\s*-\\s*[A-Z0-9 _-]+)?)\\s*$/;
  const contextLeakRe = /\\b(?:(?:built|made|powered|crafted)\\s+with\\s+(?:react(?:\\s+hooks)?|next\\.?js|vue|svelte|tailwind(?:\\s+css)?|typescript|claude|gpt|llm|ai)|100%\\s+(?:client-side|browser[- ]local|local\\s+in[- ]browser)|powered\\s+by\\s+(?:react\\s+hooks|tailwind\\s+css|webassembly|local\\s+llm))\\b/i;
  const liveBadgeRe = /\\b(?:LIVE|VERIFIED|ONLINE|ACTIVE|SYSTEM\\s+OPERATIONAL|REAL-TIME)\\b/i;
  const pulseClassRe = /\\b(?:animate-pulse|animate-ping|pulse-dot|status-dot)\\b/i;
  const hypeRe = /\\b(?:unleash\\s+the\\s+power|supercharge\\s+your|elevate\\s+your\\s+experience|unlock\\s+your\\s+full\\s+potential|reimagine\\s+the\\s+future|next-generation\\s+ai-powered|seamlessly\\s+empower)\\b/i;
  const emojiRe = /[\\u{1F300}-\\u{1FAFF}\\u{2600}-\\u{27BF}]/u;

  const seenContext = new Set();
  const seenHype = new Set();
  const allEls = Array.from(document.querySelectorAll('body *'));

  let purpleGradientCount = 0;
  let backdropBlurCount = 0;
  let neonGlowCount = 0;
  const glowSamples = [];

  const cardNodes = [];
  const fingernailCards = [];
  const cardStyleGroups = new Map();

  for (const el of allEls) {
    if (!isVisible(el)) continue;
    const st = window.getComputedStyle(el);
    const rect = el.getBoundingClientRect();
    const tag = el.tagName.toLowerCase();
    const clsStr = typeof el.className === 'string' ? el.className : '';
    const txt = (el.innerText || '').trim().replace(/\\s+/g, ' ');

    if (txt && txt.length <= 80 && el.children.length <= 1) {
      const fontSize = parseFloat(st.fontSize || '16');
      const isMonoOrUpper = /mono|courier|consolas|jetbrains|fira/i.test(st.fontFamily || '') ||
        st.textTransform === 'uppercase' || fontSize <= 14;
      if (isMonoOrUpper && eyebrowRe.test(txt) && eyebrowLabels.length < 6) {
        eyebrowLabels.push(`${cssTag(el)}: "${txt}"`);
      }
    }

    if (txt && txt.length <= 240 && ['p', 'span', 'div', 'footer', 'small', 'li', 'a', 'label'].includes(tag)) {
      if (el.children.length <= 2 && contextLeakRe.test(txt) && !seenContext.has(txt)) {
        seenContext.add(txt);
        if (contextLeakage.length < 6) {
          contextLeakage.push(`${cssTag(el)}: "${txt.slice(0, 100)}"`);
        }
      }
      if (el.children.length <= 2 && hypeRe.test(txt) && !seenHype.has(txt)) {
        seenHype.add(txt);
        if (hypeCopy.length < 6) {
          hypeCopy.push(`${cssTag(el)}: "${txt.slice(0, 100)}"`);
        }
      }
    }

    if (['h1', 'h2', 'h3'].includes(tag) && txt && txt.length <= 200 && hypeRe.test(txt) && !seenHype.has(txt)) {
      seenHype.add(txt);
      if (hypeCopy.length < 6) {
        hypeCopy.push(`${cssTag(el)}: "${txt.slice(0, 100)}"`);
      }
    }

    if (txt && txt.length <= 48 && rect.width <= 260 && rect.height <= 48 && liveBadgeRe.test(txt)) {
      const selfAnim = (st.animationName && st.animationName !== 'none') || pulseClassRe.test(clsStr);
      let childAnim = false;
      for (const ch of Array.from(el.children || [])) {
        const chSt = window.getComputedStyle(ch);
        const chCls = typeof ch.className === 'string' ? ch.className : '';
        if ((chSt && chSt.animationName && chSt.animationName !== 'none') || pulseClassRe.test(chCls)) {
          childAnim = true;
          break;
        }
      }
      if ((selfAnim || childAnim) && fakeLiveBadges.length < 6) {
        fakeLiveBadges.push(`${cssTag(el)}: "${txt}"`);
      }
    }

    if (el.matches('button, [role="button"], a[href], nav a, [role="tab"], h1, h2, h3, h4')) {
      if (txt && emojiRe.test(txt) && emojiControls.length < 8) {
        emojiControls.push(`${cssTag(el)}: "${txt.slice(0, 50)}"`);
      }
    }

    if (isPurpleGradient(st.backgroundImage)) {
      purpleGradientCount += 1;
      if (glowSamples.length < 6) glowSamples.push(`gradient:${cssTag(el)}`);
    }
    const bf = st.backdropFilter || st.webkitBackdropFilter || '';
    const blurMatch = bf.match(/blur\\(\\s*(\\d+(?:\\.\\d+)?)px\\s*\\)/i);
    if (blurMatch && parseFloat(blurMatch[1]) >= 4) {
      backdropBlurCount += 1;
      if (glowSamples.length < 6) glowSamples.push(`blur:${cssTag(el)}`);
    }
    if (st.boxShadow && st.boxShadow !== 'none') {
      const shadowMatch = st.boxShadow.match(/rgba?\\([^)]+\\)\\s+-?\\d+(?:\\.\\d+)?px\\s+-?\\d+(?:\\.\\d+)?px\\s+(\\d+(?:\\.\\d+)?)px/i) ||
        st.boxShadow.match(/-?\\d+(?:\\.\\d+)?px\\s+-?\\d+(?:\\.\\d+)?px\\s+(\\d+(?:\\.\\d+)?)px/i);
      const col = parseColor(st.boxShadow);
      const blurPx = shadowMatch ? parseFloat(shadowMatch[1]) : 0;
      if (blurPx >= 12 && isChromatic(col, 60)) {
        neonGlowCount += 1;
        if (glowSamples.length < 6) glowSamples.push(`glow:${cssTag(el)}`);
      }
    }

    const radius = parseFloat(st.borderTopLeftRadius || '0');
    const btw = parseFloat(st.borderTopWidth || '0');
    const bbw = parseFloat(st.borderBottomWidth || '0');
    const blw = parseFloat(st.borderLeftWidth || '0');
    const brw = parseFloat(st.borderRightWidth || '0');
    if (radius >= 6 && rect.width >= 120 && rect.height >= 44 && rect.width < vw * 0.98) {
      const topColor = parseColor(st.borderTopColor);
      if (btw >= 2 && btw >= bbw + 2 && isChromatic(topColor, 30) && fingernailCards.length < 8) {
        fingernailCards.push(cssTag(el));
      }
      if (Math.max(btw, bbw, blw, brw) >= 1) {
        cardNodes.push(el);
        const sig = `${Math.round(radius)}|${Math.round(btw)}|${st.borderTopColor}`;
        cardStyleGroups.set(sig, (cardStyleGroups.get(sig) || 0) + 1);
      }
    }
  }

  let nestedCardPairs = 0;
  for (let i = 0; i < cardNodes.length; i++) {
    const child = cardNodes[i];
    let p = child.parentElement;
    while (p) {
      if (cardNodes.includes(p)) {
        nestedCardPairs += 1;
        break;
      }
      p = p.parentElement;
    }
  }

  let maxRepeatedCardGroup = 0;
  for (const cnt of cardStyleGroups.values()) {
    if (cnt > maxRepeatedCardGroup) maxRepeatedCardGroup = cnt;
  }

  // Warm-paper + serif + terracotta overcorrection template detection.
  let warmBg = '';
  const bgTargets = [document.body, document.querySelector('main'), ...Array.from(document.body ? document.body.children : []).slice(0, 3)];
  for (const t of bgTargets) {
    if (!t) continue;
    const bgCol = parseColor(window.getComputedStyle(t).backgroundColor);
    if (bgCol && bgCol.a > 0.5 && bgCol.r >= 225 && bgCol.g >= 210 && bgCol.b >= 190 && bgCol.r > bgCol.g && bgCol.g > bgCol.b && (bgCol.r - bgCol.b) >= 10) {
      warmBg = window.getComputedStyle(t).backgroundColor;
      break;
    }
  }
  let serifHeading = '';
  for (const h of Array.from(document.querySelectorAll('h1, h2'))) {
    if (!isVisible(h)) continue;
    const ff = window.getComputedStyle(h).fontFamily || '';
    if (/\\b(?:georgia|playfair|merriweather|times|garamond|lora|crimson|libre\\s+baskerville|serif)\\b/i.test(ff)) {
      serifHeading = ff;
      break;
    }
  }
  let terracottaAccent = '';
  for (const act of Array.from(document.querySelectorAll('button, [role="button"], a[href]'))) {
    if (!isVisible(act)) continue;
    const st = window.getComputedStyle(act);
    for (const raw of [st.backgroundColor, st.color]) {
      const col = parseColor(raw);
      if (col && col.r >= 165 && col.g >= 55 && col.g <= 135 && col.b >= 35 && col.b <= 105 && col.r > col.g + 40) {
        terracottaAccent = `${cssTag(act)}:${raw}`;
        break;
      }
    }
    if (terracottaAccent) break;
  }

  return {
    eyebrowLabels,
    contextLeakage,
    fakeLiveBadges,
    gradientGlow: {
      purpleGradientCount,
      backdropBlurCount,
      neonGlowCount,
      samples: glowSamples,
    },
    cardStacking: {
      fingernailCards,
      maxRepeatedCardGroup,
      nestedCardPairs,
    },
    emojiControls,
    hypeCopy,
    warmPaperTemplate: {
      detected: Boolean(warmBg && serifHeading && terracottaAccent),
      bg: warmBg,
      headingFont: serifHeading,
      accent: terracottaAccent,
    },
  };
}
"""


@dataclass(frozen=True)
class UiSmellFinding:
    """Structured UI craft smell finding returned by deterministic DOM evaluation."""

    rule_id: str
    severity: Severity
    title: str
    detail: str


def evaluate_ui_smell_audit(audit: dict[str, Any], *, route: str, viewport: str) -> list[UiSmellFinding]:
    """Evaluate raw DOM/style smell metrics into concrete UiSmellFinding records."""
    findings: list[UiSmellFinding] = []
    if not isinstance(audit, dict):
        return findings

    eyebrows = [str(x) for x in (audit.get("eyebrowLabels") or []) if str(x).strip()]
    if eyebrows:
        findings.append(
            UiSmellFinding(
                rule_id="ui_smell_eyebrow_label",
                severity="low",
                title=f"Monospace eyebrow labels detected on {route} [{viewport}]",
                detail=f"Found {len(eyebrows)} eyebrow label(s): {'; '.join(eyebrows[:4])}. Fix: replace numbered/slashed prefixes with plain section headings.",
            )
        )

    leaks = [str(x) for x in (audit.get("contextLeakage") or []) if str(x).strip()]
    if leaks:
        findings.append(
            UiSmellFinding(
                rule_id="ui_smell_context_leakage",
                severity="medium",
                title=f"Internal stack/prompt context leakage in UI copy on {route} [{viewport}]",
                detail=f"Found {len(leaks)} leaked phrase(s): {'; '.join(leaks[:4])}. Fix: rewrite copy strictly from the end-user perspective without stack or build constraints.",
            )
        )

    badges = [str(x) for x in (audit.get("fakeLiveBadges") or []) if str(x).strip()]
    if badges:
        findings.append(
            UiSmellFinding(
                rule_id="ui_smell_fake_live_badge",
                severity="low",
                title=f"Decorative pulsing status badge(s) on {route} [{viewport}]",
                detail=f"Found {len(badges)} animated static status badge(s): {'; '.join(badges[:4])}. Fix: remove pulsing dots/LIVE indicators unless backed by a real live stream.",
            )
        )

    glow = audit.get("gradientGlow") or {}
    if isinstance(glow, dict):
        p_grad = int(glow.get("purpleGradientCount") or 0)
        blur_cnt = int(glow.get("backdropBlurCount") or 0)
        neon_cnt = int(glow.get("neonGlowCount") or 0)
        total_fx = p_grad + blur_cnt + neon_cnt
        samples = [str(x) for x in (glow.get("samples") or []) if str(x).strip()]
        if (p_grad >= 1 and (blur_cnt + neon_cnt) >= 1) or total_fx >= 3:
            findings.append(
                UiSmellFinding(
                    rule_id="ui_smell_purple_glow",
                    severity="low",
                    title=f"Overused gradient/blur/glow styling on {route} [{viewport}]",
                    detail=(
                        f"purple_gradients={p_grad}, backdrop_blurs={blur_cnt}, neon_glows={neon_cnt}"
                        + (f" ({', '.join(samples[:4])})" if samples else "")
                        + ". Fix: replace decorative gradients, blurs, and colored glows with flat surface hierarchy."
                    ),
                )
            )

    cards = audit.get("cardStacking") or {}
    if isinstance(cards, dict):
        nails = [str(x) for x in (cards.get("fingernailCards") or []) if str(x).strip()]
        repeated = int(cards.get("maxRepeatedCardGroup") or 0)
        nested = int(cards.get("nestedCardPairs") or 0)
        reasons: list[str] = []
        if len(nails) >= 2:
            reasons.append(f"fingernail_top_bars={len(nails)} ({', '.join(nails[:3])})")
        if repeated >= 6:
            reasons.append(f"cookie_cutter_bordered_cards={repeated}")
        if nested >= 2:
            reasons.append(f"nested_bordered_cards={nested}")
        if reasons:
            findings.append(
                UiSmellFinding(
                    rule_id="ui_smell_card_stacking",
                    severity="low",
                    title=f"Card stacking / fingernail accent bar smell on {route} [{viewport}]",
                    detail=f"{'; '.join(reasons)}. Fix: flatten nested containers, drop colored top-border bars, and vary layout density.",
                )
            )

    emojis = [str(x) for x in (audit.get("emojiControls") or []) if str(x).strip()]
    if len(emojis) >= 2:
        findings.append(
            UiSmellFinding(
                rule_id="ui_smell_emoji_icon",
                severity="low",
                title=f"Emoji used as UI icons in controls/headings on {route} [{viewport}]",
                detail=f"Found {len(emojis)} control/heading emoji(s): {'; '.join(emojis[:4])}. Fix: replace emoji icons with monochrome outline SVG icons.",
            )
        )

    hype = [str(x) for x in (audit.get("hypeCopy") or []) if str(x).strip()]
    if hype:
        findings.append(
            UiSmellFinding(
                rule_id="ui_smell_hype_copy",
                severity="low",
                title=f"Generic startup/AI hype copy detected on {route} [{viewport}]",
                detail=f"Found {len(hype)} hype phrase(s): {'; '.join(hype[:4])}. Fix: replace vague buzzwords with concrete product actions and facts.",
            )
        )

    warm = audit.get("warmPaperTemplate") or {}
    if isinstance(warm, dict) and bool(warm.get("detected")):
        findings.append(
            UiSmellFinding(
                rule_id="ui_smell_warm_paper_template",
                severity="low",
                title=f"Warm-paper + serif + terracotta template overcorrection on {route} [{viewport}]",
                detail=(
                    f"bg={warm.get('bg')}, heading_font={warm.get('headingFont')}, accent={warm.get('accent')}. "
                    "Fix: match palette and typography to the product's actual domain instead of a warm-editorial preset."
                ),
            )
        )

    return findings
