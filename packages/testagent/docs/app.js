(() => {
  'use strict';

  const LAYERS = {
    core: {
      role: 'Zero-dependency contracts',
      globs: 'testagent/contracts.py, testagent/paths.py, testagent/jsonparse.py',
      forbids: 'all downstream layers (allow_imports_from = [])',
    },
    infra: {
      role: 'Sandboxes, privacy, protocols',
      globs: 'languages/**, protocols/**, privacy/**, sandbox/**, store/**, gateway/**, evidence/**, targets/**, repo_reader.py, config.py',
      forbids: 'ui, arch, probes, feedback, cli',
    },
    arch: {
      role: 'ArchMap and entropy rules',
      globs: 'testagent/arch/**',
      forbids: 'ui, probes, feedback, cli',
    },
    ui: {
      role: 'Playwright Feature Maps',
      globs: 'testagent/ui/**',
      forbids: 'arch, probes, feedback, cli',
    },
    probes: {
      role: 'Deterministic and LLM probes',
      globs: 'testagent/probes/**',
      forbids: 'feedback, cli',
    },
    feedback: {
      role: 'Reports, SARIF, MCP server',
      globs: 'testagent/feedback/**',
      forbids: 'cli',
    },
    cli: {
      role: 'CLI entrypoints and installer',
      globs: 'testagent/smart.py, testagent/cli.py, testagent/commands/**, testagent/install.py, testagent/triggers/**',
      forbids: 'none (top orchestration layer)',
    },
  };

  const PILLARS = {
    protocol: {
      title: 'Protocol-first core',
      ref: 'DESIGN.md §1, §4',
      invariant: 'Core consumes SARIF 2.1.0, JUnit XML, git diff, MCP, and LanguageSpec only.',
      mechanism: 'Stdlib parsers plus Tree-sitter grammars across six languages.',
      rejection: 'Missing tools emit explicit status codes instead of regex guesswork.',
      stage: 'discover',
    },
    isolation: {
      title: 'Zero-write isolation',
      ref: 'DESIGN.md §1, §4, §7',
      invariant: 'Target repositories stay strictly read-only across every probe and verifier run.',
      mechanism: 'ExecSandbox throwaway clones, ephemeral loopback ports, and isolated TESTAGENT_HOME state.',
      rejection: 'Targets are never patched in place; fixes prove themselves in sandbox copies.',
      stage: 'verify',
    },
    sovereignty: {
      title: 'Fail-closed sovereignty',
      ref: 'DESIGN.md §1, §5',
      invariant: 'No silent fallbacks, no unknown config tolerance, and zero tier climbing above budget.',
      mechanism: 'PermissionMatrix, EgressGuard, vault.db pseudonymization, and zero-content receipts.',
      rejection: 'Missing filters emit denied_no_filter; prompt text and keys are never logged.',
      stage: 'gate',
    },
    evidence: {
      title: 'Two-layer evidence',
      ref: 'DESIGN.md §1, §6, §7, §11',
      invariant: 'Every LLM hypothesis requires deterministic proof before promotion to a finding.',
      mechanism: 'Pair deterministic baseline probes with Playwright replay scripts and cross-model checks.',
      rejection: 'Unreproduced simulation or model claims are dropped instead of emitting false alerts.',
      stage: 'gate',
    },
    entropy: {
      title: 'Isomorphic deletion',
      ref: 'DESIGN.md §2, §7',
      invariant: 'Governance pairs ArchMap entropy with Axiomatic FR-DP lower-triangular matrices.',
      mechanism: 'Tarjan SCCs, AST clones, SSOT drift, and FR-DP topological independence checks.',
      rejection: 'Fails coupled FR groups, upper-triangle violations, and unmigrated shims via expect_deleted.',
      stage: 'analyze',
    },
  };

  const timers = new WeakMap();
  let lastAnnouncement = '';

  function legacyCopy(text) {
    const previousFocus = document.activeElement;
    const field = document.createElement('textarea');
    field.value = text;
    field.setAttribute('readonly', '');
    field.style.cssText = 'position:fixed;inset-block-start:0;opacity:0';
    document.body.append(field);
    field.select();
    try {
      return document.execCommand('copy');
    } finally {
      field.remove();
      previousFocus?.focus({ preventScroll: true });
    }
  }

  function reportCopy(button, ok) {
    const tip = button.nextElementSibling;
    clearTimeout(timers.get(button));
    button.removeAttribute('data-copied');
    button.removeAttribute('data-failed');
    let message = ok ? 'Copied' : 'Copy failed';
    if (message === lastAnnouncement) message += '\u00A0';
    lastAnnouncement = message;
    if (tip) tip.textContent = '';
    void button.offsetWidth;
    button.setAttribute(ok ? 'data-copied' : 'data-failed', '');
    if (tip) requestAnimationFrame(() => { tip.textContent = message; });
    timers.set(button, setTimeout(() => {
      button.removeAttribute('data-copied');
      button.removeAttribute('data-failed');
      if (tip) tip.textContent = '';
    }, 2000));
  }

  async function copyFromTarget(button, target) {
    const text = target.matches('input, textarea') ? target.value : target.innerText.trim();
    if (!text) return;
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        reportCopy(button, true);
      } else if (legacyCopy(text)) {
        reportCopy(button, true);
      } else {
        reportCopy(button, false);
      }
    } catch {
      try {
        reportCopy(button, legacyCopy(text));
      } catch {
        reportCopy(button, false);
      }
    }
  }

  document.addEventListener('command', (event) => {
    if (event.command === '--copy' && event.target) {
      copyFromTarget(event.source, event.target);
    }
  }, true);

  if (!('CommandEvent' in window)) {
    document.addEventListener('click', (event) => {
      if (event.defaultPrevented) return;
      const button = event.target.closest('button[command="--copy"]');
      if (!button) return;
      const target = document.getElementById(button.getAttribute('commandfor') || '');
      if (target) copyFromTarget(button, target);
    });
  }

  function initTabs() {
    document.querySelectorAll('[data-tabs]').forEach((root) => {
      const tablist = root.querySelector('[role="tablist"], [focusgroup^="tablist"]');
      if (!tablist) return;
      const tabs = Array.from(tablist.querySelectorAll('[role="tab"]'));
      const panels = tabs.map((tab) =>
        root.querySelector(`[role="tabpanel"][aria-labelledby="${tab.id}"]`)
      );

      function activate(nextTab, moveFocus = false) {
        tabs.forEach((tab, index) => {
          const selected = tab === nextTab;
          const panel = panels[index];
          tab.setAttribute('aria-selected', String(selected));
          tab.toggleAttribute('focusgroupstart', selected);
          tab.setAttribute('tabindex', selected ? '0' : '-1');
          if (panel) {
            if (selected) {
              panel.hidden = false;
              panel.setAttribute('tabindex', '0');
            } else {
              panel.hidden = 'until-found';
              panel.removeAttribute('tabindex');
            }
          }
        });
        if (moveFocus) {
          nextTab.focus();
          nextTab.scrollIntoView({ block: 'nearest', inline: 'nearest' });
        }
      }

      tabs.forEach((tab) => {
        tab.addEventListener('click', () => activate(tab));
        tab.addEventListener('focus', () => activate(tab));
        tab.addEventListener('keydown', (event) => {
          const idx = tabs.indexOf(tab);
          let nextIdx = -1;
          if (event.key === 'ArrowRight') nextIdx = (idx + 1) % tabs.length;
          if (event.key === 'ArrowLeft') nextIdx = (idx - 1 + tabs.length) % tabs.length;
          if (event.key === 'Home') nextIdx = 0;
          if (event.key === 'End') nextIdx = tabs.length - 1;
          if (nextIdx >= 0) {
            event.preventDefault();
            activate(tabs[nextIdx], true);
          }
        });
      });

      panels.forEach((panel, index) => {
        panel?.addEventListener('beforematch', () => {
          activate(tabs[index]);
        });
      });

      const initial = tabs.find((tab) => tab.getAttribute('aria-selected') === 'true') || tabs[0];
      if (initial) activate(initial);
    });
  }

  function initLayerMap() {
    const buttons = Array.from(document.querySelectorAll('.layer-node[data-layer], .fr-row-btn[data-layer]'));
    const edges = Array.from(document.querySelectorAll('.arch-edge[data-edge]'));
    const titleEl = document.getElementById('layer-title');
    const roleEl = document.getElementById('layer-role');
    const globsEl = document.getElementById('layer-globs');
    const forbidsEl = document.getElementById('layer-forbids');
    if (!buttons.length || !titleEl) return;

    function selectLayer(name) {
      const spec = LAYERS[name];
      if (!spec) return;
      buttons.forEach((btn) => {
        btn.setAttribute('aria-pressed', String(btn.dataset.layer === name));
      });
      edges.forEach((edge) => {
        edge.classList.toggle('is-active', edge.dataset.edge === name);
      });
      titleEl.textContent = name;
      if (roleEl) roleEl.textContent = spec.role;
      if (globsEl) globsEl.textContent = spec.globs;
      if (forbidsEl) forbidsEl.textContent = spec.forbids;
    }

    buttons.forEach((btn) => {
      btn.addEventListener('click', () => selectLayer(btn.dataset.layer));
    });
    selectLayer('core');
  }

  function initToolFilter() {
    const form = document.getElementById('tool-search-form');
    const input = document.getElementById('tool-jump');
    const mcpTab = document.getElementById('tab-mcp');
    const statusEl = document.getElementById('mcp-filter-status');
    const rows = Array.from(document.querySelectorAll('#mcp-tools-table tbody tr'));
    if (!input || !rows.length) return;

    function applyFilter() {
      const q = input.value.trim().toLowerCase();
      if (q && mcpTab && mcpTab.getAttribute('aria-selected') !== 'true') {
        mcpTab.click();
      }
      let shown = 0;
      rows.forEach((row) => {
        const hay = `${row.dataset.tool || ''} ${row.textContent || ''}`.toLowerCase();
        const match = !q || hay.includes(q);
        row.hidden = !match;
        if (match) shown += 1;
      });
      if (statusEl) {
        statusEl.textContent = q ? `${shown} of ${rows.length} MCP tools match` : '';
      }
    }

    input.addEventListener('input', applyFilter);
    form?.addEventListener('submit', (event) => {
      event.preventDefault();
      applyFilter();
      const target = document.getElementById('mcp-tools-table') || document.getElementById('sovereignty');
      const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      target?.scrollIntoView({ behavior: reduced ? 'auto' : 'smooth', block: 'center' });
    });
  }

  function initAsciiField() {
    const canvas = document.getElementById('hero-field');
    const toggle = document.getElementById('field-toggle');
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)');
    const styles = getComputedStyle(document.documentElement);
    const palette = [
      styles.getPropertyValue('--color-glyph-1').trim(),
      styles.getPropertyValue('--color-glyph-2').trim(),
      styles.getPropertyValue('--color-glyph-3').trim(),
      styles.getPropertyValue('--color-glyph-4').trim(),
      styles.getPropertyValue('--color-accent-deep').trim(),
    ];
    const fontFamily = styles.getPropertyValue('--font-outlier').trim() || 'monospace';
    const rawRamp = ['%', '#', '?', '*', '+', ':', '.', ' '];
    const okRamp = ['=', '-', ':', '.', ' ', ' ', ' ', ' '];

    const state = {
      width: 0,
      height: 0,
      cols: 0,
      rows: 0,
      tick: 0,
      seen: true,
      held: reducedMotion.matches,
      pointerX: -9999,
      pointerY: -9999,
      rafId: 0,
      lastFrame: 0,
    };

    function resize() {
      const rect = canvas.getBoundingClientRect();
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      state.width = Math.max(1, Math.floor(rect.width));
      state.height = Math.max(1, Math.floor(rect.height));
      canvas.width = Math.floor(state.width * dpr);
      canvas.height = Math.floor(state.height * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      state.cols = Math.ceil(state.width / 10);
      state.rows = Math.ceil(state.height / 18);
      drawFrame();
    }

    function drawFrame() {
      ctx.clearRect(0, 0, state.width, state.height);
      ctx.font = `12px ${fontFamily}`;
      ctx.textBaseline = 'top';
      const t = state.tick * 0.03;

      for (let r = 0; r < state.rows; r += 1) {
        const y = r * 18;
        for (let c = 0; c < state.cols; c += 1) {
          const x = c * 10;
          const progress = c / Math.max(1, state.cols - 1);
          const wave = Math.sin(c * 0.16 - t + r * 0.24) * 0.5 + 0.5;
          const ripple = Math.cos(r * 0.31 + t * 0.6) * 0.5 + 0.5;
          const dx = x - state.pointerX;
          const dy = y - state.pointerY;
          const dist = Math.hypot(dx, dy);
          const lens = dist < 110 ? (1 - dist / 110) * 0.45 : 0;

          const energy = (1 - progress * 0.65) * (wave * 0.65 + ripple * 0.35) + lens;
          if (energy < 0.22) continue;

          const ramp = progress > 0.52 ? okRamp : rawRamp;
          const chIndex = Math.min(ramp.length - 1, Math.floor((1 - Math.min(1, energy)) * ramp.length));
          const ch = ramp[chIndex];
          if (ch === ' ') continue;

          const colorIndex = Math.min(
            palette.length - 1,
            Math.max(0, Math.floor(Math.min(0.99, energy) * palette.length))
          );
          ctx.fillStyle = palette[colorIndex];
          ctx.fillText(ch, x, y);
        }
      }
    }

    function loop(now) {
      if (state.held || !state.seen || reducedMotion.matches) {
        state.rafId = 0;
        return;
      }
      if (now - state.lastFrame >= 33) {
        state.lastFrame = now;
        state.tick += 1;
        drawFrame();
      }
      state.rafId = requestAnimationFrame(loop);
    }

    function sync() {
      const active = state.seen && !state.held && !reducedMotion.matches;
      if (toggle) {
        toggle.textContent = state.held ? 'Play field' : 'Pause field';
        toggle.setAttribute('aria-pressed', String(state.held));
      }
      if (active && !state.rafId) {
        state.rafId = requestAnimationFrame(loop);
      }
    }

    canvas.parentElement?.addEventListener('pointermove', (event) => {
      const rect = canvas.getBoundingClientRect();
      state.pointerX = event.clientX - rect.left;
      state.pointerY = event.clientY - rect.top;
    });

    canvas.parentElement?.addEventListener('pointerleave', () => {
      state.pointerX = -9999;
      state.pointerY = -9999;
    });

    toggle?.addEventListener('click', () => {
      state.held = !state.held;
      sync();
    });

    new IntersectionObserver(([entry]) => {
      state.seen = Boolean(entry?.isIntersecting);
      sync();
    }).observe(canvas);

    window.addEventListener('resize', resize, { passive: true });
    resize();
    sync();
  }

  function initPhilosophy() {
    const buttons = Array.from(document.querySelectorAll('.pillar-btn[data-pillar]'));
    const steps = Array.from(document.querySelectorAll('.method-step[data-stage]'));
    const titleEl = document.getElementById('pillar-title');
    const refEl = document.getElementById('pillar-ref');
    const invEl = document.getElementById('pillar-invariant');
    const mechEl = document.getElementById('pillar-mechanism');
    const rejEl = document.getElementById('pillar-rejection');
    if (!buttons.length || !titleEl) return;

    function selectPillar(key) {
      const spec = PILLARS[key];
      if (!spec) return;
      buttons.forEach((btn) => {
        btn.setAttribute('aria-pressed', String(btn.dataset.pillar === key));
      });
      steps.forEach((step) => {
        step.classList.toggle('is-active', step.dataset.stage === spec.stage);
      });
      titleEl.textContent = spec.title;
      if (refEl) refEl.textContent = spec.ref;
      if (invEl) invEl.textContent = spec.invariant;
      if (mechEl) mechEl.textContent = spec.mechanism;
      if (rejEl) rejEl.textContent = spec.rejection;
    }

    buttons.forEach((btn) => {
      btn.addEventListener('click', () => selectPillar(btn.dataset.pillar));
    });
    selectPillar('protocol');
  }

  initTabs();
  initPhilosophy();
  initLayerMap();
  initToolFilter();
  initAsciiField();
})();
