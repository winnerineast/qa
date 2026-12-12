(function () {
  "use strict";

  var THEME_STORAGE_KEY = "relman-color-scheme";
  var TAB_IDS = ["queue", "review", "validate", "formal"];

  function readStoredScheme() {
    try {
      var val = localStorage.getItem(THEME_STORAGE_KEY);
      if (val === "light" || val === "dark") {
        return val;
      }
    } catch (_) {
    }
    return null;
  }

  function applyColorScheme(scheme) {
    var meta = document.querySelector('meta[name="color-scheme"]');
    if (meta) {
      meta.setAttribute("content", scheme || "light dark");
    }
    if (scheme === "light" || scheme === "dark") {
      document.documentElement.dataset.mode = scheme;
    } else {
      delete document.documentElement.dataset.mode;
    }
  }

  applyColorScheme(readStoredScheme());

  var appState = {
    snapshot: null,
    ketchup: null,
    activeTab: "queue",
    loading: true,
    transientError: "",
    sse: null,
    reconnectTimer: null
  };

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function appendDataCell(tr, label, text, cls) {
    var td = document.createElement("td");
    td.setAttribute("data-label", label);
    if (cls) {
      td.className = cls;
    }
    td.textContent = text !== undefined && text !== null && text !== "" ? String(text) : "-";
    tr.appendChild(td);
    return td;
  }

  function appendPillCell(tr, label, text, variant, extraClass) {
    var td = document.createElement("td");
    td.setAttribute("data-label", label);
    var cls = "pill pill--" + variant + (extraClass ? " " + extraClass : "");
    td.appendChild(el("span", cls, text));
    tr.appendChild(td);
    return td;
  }

  function createArrowSvg() {
    var ns = "http://www.w3.org/2000/svg";
    var svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 16 16");
    svg.setAttribute("width", "14");
    svg.setAttribute("height", "14");
    svg.setAttribute("aria-hidden", "true");
    var path = document.createElementNS(ns, "path");
    path.setAttribute("d", "M3 8h9m0 0-3-3m3 3-3 3");
    path.setAttribute("fill", "none");
    path.setAttribute("stroke", "currentColor");
    path.setAttribute("stroke-width", "1.75");
    path.setAttribute("stroke-linecap", "round");
    path.setAttribute("stroke-linejoin", "round");
    svg.appendChild(path);
    return svg;
  }

  function getOperatorActor() {
    var input = document.getElementById("operator-actor");
    var val = input ? input.value.trim() : "";
    return val || "release-operator";
  }

  function announce(msg) {
    var live = document.getElementById("sr-announcer");
    if (live) {
      live.textContent = msg;
    }
  }

  function setPill(node, text, variant) {
    if (!node) {
      return;
    }
    node.textContent = text;
    node.className = "pill pill--" + variant;
  }

  function verdictVariant(verdict) {
    if (verdict === "PASS") {
      return "ok";
    }
    if (verdict === "PASS+NOTES") {
      return "warn";
    }
    if (verdict === "FAIL") {
      return "danger";
    }
    return "neutral";
  }

  function formatTimestamp(raw) {
    if (!raw) {
      return "-";
    }
    var d = new Date(raw);
    if (Number.isNaN(d.getTime())) {
      return String(raw);
    }
    return d.toISOString().replace("T", " ").slice(0, 19) + "Z";
  }

  function updateThemeToggleUI(systemDarkQuery) {
    var stored = readStoredScheme();
    var isDark = stored ? stored === "dark" : systemDarkQuery.matches;
    var btn = document.getElementById("theme-toggle");
    var label = document.getElementById("theme-toggle-text");
    if (label) {
      label.textContent = isDark ? "Light mode" : "Dark mode";
    }
    if (btn) {
      btn.setAttribute("aria-label", isDark ? "Switch to light mode" : "Switch to dark mode");
    }
  }

  function setupThemeToggle() {
    var mql = window.matchMedia("(prefers-color-scheme: dark)");
    updateThemeToggleUI(mql);

    var btn = document.getElementById("theme-toggle");
    if (btn) {
      btn.addEventListener("click", function () {
        var stored = readStoredScheme();
        var systemDark = mql.matches;
        var rendered = stored || (systemDark ? "dark" : "light");
        var target = rendered === "dark" ? "light" : "dark";
        var matchesSystem = (target === "dark" && systemDark) || (target === "light" && !systemDark);

        try {
          if (matchesSystem) {
            localStorage.removeItem(THEME_STORAGE_KEY);
          } else {
            localStorage.setItem(THEME_STORAGE_KEY, target);
          }
        } catch (_) {
        }

        applyColorScheme(matchesSystem ? null : target);
        updateThemeToggleUI(mql);
      });
    }

    if (typeof mql.addEventListener === "function") {
      mql.addEventListener("change", function () {
        updateThemeToggleUI(mql);
      });
    }

    window.addEventListener("storage", function (e) {
      if (e.key === THEME_STORAGE_KEY) {
        applyColorScheme(readStoredScheme());
        updateThemeToggleUI(mql);
      }
    });
  }

  function setupDialogDismissFallback() {
    var dialogs = document.querySelectorAll("dialog");
    dialogs.forEach(function (dlg) {
      dlg.addEventListener("close", function () {
        dlg.returnValue = "";
      });
    });

    if (!("closedBy" in HTMLDialogElement.prototype)) {
      var outside = function (e, dialog) {
        var r = dialog.getBoundingClientRect();
        return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
      };
      document.querySelectorAll('dialog[closedby="any"]').forEach(function (dlg) {
        var pressedOutside = false;
        dlg.addEventListener("pointerdown", function (e) {
          pressedOutside = outside(e, dlg);
        });
        dlg.addEventListener("pointerup", function (e) {
          if (pressedOutside && outside(e, dlg)) {
            dlg.close("backdrop");
          }
          pressedOutside = false;
        });
      });
    }
  }

  function selectTab(tabName, moveFocus) {
    if (TAB_IDS.indexOf(tabName) < 0) {
      return;
    }
    appState.activeTab = tabName;
    var tabs = document.querySelectorAll('#dashboard-tablist [role="tab"]');
    tabs.forEach(function (tab) {
      var name = tab.getAttribute("data-tab");
      var isSelected = name === tabName;
      tab.setAttribute("aria-selected", isSelected ? "true" : "false");
      tab.setAttribute("tabindex", isSelected ? "0" : "-1");
      var panel = document.getElementById("panel-" + name);
      if (panel) {
        panel.hidden = !isSelected;
      }
      if (isSelected) {
        if (typeof tab.scrollIntoView === "function") {
          tab.scrollIntoView({ block: "nearest", inline: "nearest" });
        }
        if (moveFocus) {
          tab.focus();
        }
      }
    });
  }

  function setupTabs() {
    var tablist = document.getElementById("dashboard-tablist");
    if (!tablist) {
      return;
    }
    var tabs = Array.prototype.slice.call(tablist.querySelectorAll('[role="tab"]'));
    tabs.forEach(function (tab) {
      tab.addEventListener("click", function () {
        selectTab(tab.getAttribute("data-tab"), false);
      });
    });

    tablist.addEventListener("keydown", function (e) {
      var currentIdx = TAB_IDS.indexOf(appState.activeTab);
      if (currentIdx < 0) {
        currentIdx = 0;
      }
      var targetIdx = -1;
      if (e.key === "ArrowRight") {
        targetIdx = (currentIdx + 1) % TAB_IDS.length;
      } else if (e.key === "ArrowLeft") {
        targetIdx = (currentIdx - 1 + TAB_IDS.length) % TAB_IDS.length;
      } else if (e.key === "Home") {
        targetIdx = 0;
      } else if (e.key === "End") {
        targetIdx = TAB_IDS.length - 1;
      }
      if (targetIdx >= 0) {
        e.preventDefault();
        selectTab(TAB_IDS[targetIdx], true);
      }
    });
  }

  function parseDeepLinkCR() {
    var match = /^#cr\/(\d+)$/.exec(window.location.hash || "");
    return match ? Number(match[1]) : null;
  }

  function applyHashHighlight(scrollToMatch) {
    var targetCR = parseDeepLinkCR();
    if (targetCR !== null && appState.activeTab !== "queue") {
      selectTab("queue", false);
    }
    var rows = document.querySelectorAll("#queue-tbody tr[data-cr-number]");
    rows.forEach(function (row) {
      var num = Number(row.getAttribute("data-cr-number"));
      var match = targetCR !== null && num === targetCR;
      row.classList.toggle("is-highlighted", match);
      if (match) {
        row.setAttribute("aria-current", "true");
        if (scrollToMatch) {
          var reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
          row.scrollIntoView({ behavior: reduced ? "auto" : "smooth", block: "nearest" });
        }
      } else {
        row.removeAttribute("aria-current");
      }
    });
  }

  function summarizeChecks(checks) {
    var list = Array.isArray(checks) ? checks : [];
    var ok = 0;
    var fail = 0;
    var pending = 0;
    list.forEach(function (chk) {
      if (chk.conclusion === "success" || chk.conclusion === "neutral" || chk.conclusion === "skipped") {
        ok += 1;
      } else if (chk.conclusion === "failure" || chk.conclusion === "cancelled") {
        fail += 1;
      } else {
        pending += 1;
      }
    });
    if (list.length === 0) {
      return { text: "No checks", variant: "neutral" };
    }
    var variant = fail > 0 ? "danger" : pending > 0 ? "warn" : "ok";
    return {
      text: ok + " pass, " + fail + " fail, " + pending + " pending",
      variant: variant
    };
  }

  function countUnresolvedThreads(threads) {
    var list = Array.isArray(threads) ? threads : [];
    var count = 0;
    list.forEach(function (t) {
      if (!t.resolved) {
        count += 1;
      }
    });
    return count;
  }

  function renderTopBar(snap) {
    var versionBadge = document.getElementById("version-badge");
    var envIndicator = document.getElementById("env-indicator");
    var cfIndicator = document.getElementById("cf-indicator");
    var lockIndicator = document.getElementById("lock-indicator");
    var andonBtn = document.getElementById("andon-trigger");
    var andonLabel = document.getElementById("andon-trigger-label");

    if (versionBadge) {
      versionBadge.textContent = "v" + (snap.version || "2.0.0-dev").replace(/^v/, "");
    }
    var envName = snap.env || "dev";
    setPill(envIndicator, "Env: " + envName, envName === "prod" ? "warn" : "neutral");

    var cf = typeof snap.requiredCfLevel === "number" ? snap.requiredCfLevel : 0;
    setPill(cfIndicator, "CF Level " + cf, cf >= 3 ? "ok" : "neutral");

    var locked = Boolean(snap.prodPolicyLock);
    setPill(lockIndicator, locked ? "Policy lock: active" : "Policy lock: off", locked ? "warn" : "neutral");

    var active = Boolean(snap.andon && snap.andon.active);
    if (andonLabel) {
      andonLabel.textContent = active ? "Clear Andon" : "ANDON Stop";
    }
    if (andonBtn) {
      andonBtn.className = active ? "btn btn--secondary" : "btn btn--danger";
    }
  }

  function renderGovernance(snap) {
    var repoSummary = document.getElementById("repo-summary");
    if (repoSummary) {
      if (snap.repo && snap.repo.namespace && snap.repo.name) {
        repoSummary.textContent = snap.repo.forge + " (" + snap.repo.host + "): " + snap.repo.namespace + "/" + snap.repo.name;
      } else if (snap.repoRoot) {
        repoSummary.textContent = "Local repository: " + snap.repoRoot;
      } else {
        repoSummary.textContent = "No forge repository bound to this session";
      }
    }
    var reviewRepoInput = document.getElementById("review-repo-root-input");
    if (reviewRepoInput && !reviewRepoInput.value && snap.repoRoot) {
      reviewRepoInput.value = snap.repoRoot;
    }
    var reviewExcludeInput = document.getElementById("review-exclude-input");
    if (reviewExcludeInput && !reviewExcludeInput.value && Array.isArray(snap.defaultExcludeDirs) && snap.defaultExcludeDirs.length > 0) {
      reviewExcludeInput.value = snap.defaultExcludeDirs.join(", ");
    }

    var storedTrust = snap.trustMode || "supervised";
    var effectiveTrust = snap.effectiveTrust || storedTrust;
    var trustSummary = document.getElementById("trust-effective-summary");
    if (trustSummary) {
      var suffix = snap.prodPolicyLock && storedTrust !== effectiveTrust ? " (clamped by policy lock)" : "";
      trustSummary.textContent = "Stored: " + storedTrust + " | Effective: " + effectiveTrust + suffix;
    }

    document.querySelectorAll(".trust-btn[data-trust-mode]").forEach(function (btn) {
      var mode = btn.getAttribute("data-trust-mode");
      btn.setAttribute("aria-pressed", mode === storedTrust ? "true" : "false");
    });

    var dec = snap.stackDecision;
    var statusEl = document.getElementById("decision-status-val");
    var exitEl = document.getElementById("decision-exit-val");
    var verifiedEl = document.getElementById("decision-verified-val");
    var ceilingEl = document.getElementById("decision-ceiling-val");

    if (dec) {
      if (statusEl) {
        statusEl.textContent = dec.status;
      }
      if (exitEl) {
        exitEl.textContent = String(dec.exitCode);
      }
      if (verifiedEl) {
        verifiedEl.textContent = Array.isArray(dec.verifiedRunIds) && dec.verifiedRunIds.length > 0
          ? dec.verifiedRunIds.map(function (id) { return "#" + id; }).join(", ")
          : "None";
      }
      if (ceilingEl) {
        ceilingEl.textContent = dec.ceilingCrNumber ? "#" + dec.ceilingCrNumber : "Unbounded";
      }
    } else {
      if (statusEl) {
        statusEl.textContent = "Pending refresh";
      }
      if (exitEl) {
        exitEl.textContent = "-";
      }
      if (verifiedEl) {
        verifiedEl.textContent = "-";
      }
      if (ceilingEl) {
        ceilingEl.textContent = "-";
      }
    }

    var andonBanner = document.getElementById("andon-banner");
    var andonDetail = document.getElementById("andon-banner-detail");
    if (andonBanner && andonDetail) {
      if (snap.andon && snap.andon.active) {
        andonBanner.hidden = false;
        var parts = [snap.andon.reason || "Systemic block active"];
        if (snap.andon.raisedBy) {
          parts.push("Raised by " + snap.andon.raisedBy);
        }
        if (snap.andon.agentId) {
          parts.push("Agent " + snap.andon.agentId);
        }
        if (snap.andon.raisedAt) {
          parts.push("At " + formatTimestamp(snap.andon.raisedAt));
        }
        andonDetail.textContent = parts.join(" | ");
      } else {
        andonBanner.hidden = true;
      }
    }

    var blockerBanner = document.getElementById("blocker-banner");
    var blockerTitle = document.getElementById("blocker-banner-title");
    var blockerDetail = document.getElementById("blocker-banner-detail");
    if (blockerBanner && blockerTitle && blockerDetail) {
      if (dec && dec.blocker && (!snap.andon || !snap.andon.active)) {
        blockerBanner.hidden = false;
        var crLabel = dec.blocker.crNumber ? " on CR #" + dec.blocker.crNumber : "";
        blockerTitle.textContent = "Blocker (" + dec.blocker.kind + ", exit " + dec.exitCode + ")" + crLabel;
        blockerDetail.textContent = dec.blocker.detail
          ? dec.blocker.summary + ": " + dec.blocker.detail
          : dec.blocker.summary;
      } else {
        blockerBanner.hidden = true;
      }
    }

    var errBanner = document.getElementById("error-banner");
    var errDetail = document.getElementById("error-banner-detail");
    if (errBanner && errDetail) {
      var errMsg = appState.transientError || snap.lastError || "";
      if (errMsg) {
        errBanner.hidden = false;
        errDetail.textContent = errMsg;
      } else {
        errBanner.hidden = true;
      }
    }
  }

  function stackMarkerForCR(crNumber, dec) {
    if (!dec) {
      return { text: "Unchecked", variant: "neutral" };
    }
    var verified = Array.isArray(dec.verifiedRunIds) ? dec.verifiedRunIds : [];
    if (verified.indexOf(crNumber) >= 0) {
      return { text: "Verified run", variant: "ok" };
    }
    if (dec.ceilingCrNumber === crNumber) {
      return { text: "Ceiling blocker", variant: "warn" };
    }
    if (dec.pendingCrNumber === crNumber) {
      return { text: "Pending checks", variant: "warn" };
    }
    if (dec.blocker && dec.blocker.crNumber === crNumber) {
      return { text: "Blocker (" + dec.blocker.kind + ")", variant: "danger" };
    }
    return { text: "Waiting above ceiling", variant: "neutral" };
  }

  function renderQueue(snap) {
    var loadingBox = document.getElementById("queue-loading");
    var emptyBox = document.getElementById("queue-empty");
    var tableWrap = document.getElementById("queue-table-wrap");
    var tbody = document.getElementById("queue-tbody");
    var countEl = document.getElementById("queue-count");

    var entries = Array.isArray(snap.entries) ? snap.entries : [];
    if (countEl) {
      countEl.textContent = entries.length === 1 ? "1 change request" : entries.length + " change requests";
    }

    if (loadingBox) {
      loadingBox.hidden = !appState.loading;
    }

    if (appState.loading) {
      if (emptyBox) {
        emptyBox.hidden = true;
      }
      if (tableWrap) {
        tableWrap.hidden = true;
      }
      return;
    }

    if (entries.length === 0) {
      if (emptyBox) {
        emptyBox.hidden = false;
      }
      if (tableWrap) {
        tableWrap.hidden = true;
      }
      if (tbody) {
        tbody.replaceChildren();
      }
      return;
    }

    if (emptyBox) {
      emptyBox.hidden = true;
    }
    if (tableWrap) {
      tableWrap.hidden = false;
    }

    var fragment = document.createDocumentFragment();
    entries.forEach(function (entry) {
      var cr = entry.cr || {};
      var tr = document.createElement("tr");
      tr.setAttribute("data-cr-number", String(cr.number));

      var th = document.createElement("th");
      th.setAttribute("scope", "row");
      var crLink = el("a", "cr-link tabular", "#" + cr.number);
      crLink.href = "#cr/" + cr.number;
      th.appendChild(crLink);
      tr.appendChild(th);

      var tdBranch = document.createElement("td");
      tdBranch.setAttribute("data-label", "Branch flow");
      var flow = el("span", "branch-flow");
      flow.appendChild(el("code", "branch-code", cr.headBranch || "-"));
      flow.appendChild(createArrowSvg());
      flow.appendChild(el("code", "branch-code", cr.baseBranch || "-"));
      tdBranch.appendChild(flow);
      if (cr.parentNumber) {
        tdBranch.appendChild(el("div", "cell-secondary tabular", "Stacked on #" + cr.parentNumber));
      }
      tr.appendChild(tdBranch);

      var tdTitle = document.createElement("td");
      tdTitle.setAttribute("data-label", "Title and author");
      tdTitle.className = "cell-wrap";
      tdTitle.appendChild(el("div", "cell-primary", cr.title || "Untitled change request"));
      var authorText = "Author: " + (cr.author || "unknown") + (cr.isDraft ? " (draft)" : "");
      tdTitle.appendChild(el("div", "cell-secondary", authorText));
      tr.appendChild(tdTitle);

      var tdState = document.createElement("td");
      tdState.setAttribute("data-label", "State and mergeability");
      var mergeVariant = cr.mergeability === "mergeable" ? "ok" : cr.mergeability === "conflicting" ? "danger" : "warn";
      tdState.appendChild(el("span", "pill pill--" + mergeVariant, (cr.state || "open") + " / " + (cr.mergeability || "unknown")));
      var approvals = cr.approvals || {};
      var approvedCount = Array.isArray(approvals.approvedBy) ? approvals.approvedBy.length : 0;
      var requiredCount = typeof approvals.requiredCount === "number" ? approvals.requiredCount : 0;
      var reviewLine = "Review: " + (cr.reviewDecision || "none") + " (" + approvedCount + "/" + requiredCount + ")";
      if (approvals.blockedBySoD) {
        reviewLine += " (SoD blocked)";
      }
      tdState.appendChild(el("div", "cell-secondary tabular", reviewLine));
      tr.appendChild(tdState);

      var tdChecks = document.createElement("td");
      tdChecks.setAttribute("data-label", "Checks and CF level");
      var chkSum = summarizeChecks(cr.checks);
      tdChecks.appendChild(el("span", "pill pill--" + chkSum.variant + " tabular", chkSum.text));
      var cfLevel = typeof snap.requiredCfLevel === "number" ? snap.requiredCfLevel : 0;
      tdChecks.appendChild(el("div", "cell-secondary tabular", "Required CF Level " + cfLevel));
      tr.appendChild(tdChecks);

      var tdThreads = document.createElement("td");
      tdThreads.setAttribute("data-label", "Unresolved threads");
      var unresolved = countUnresolvedThreads(cr.threads);
      tdThreads.appendChild(el("span", "pill pill--" + (unresolved > 0 ? "warn" : "ok") + " tabular", String(unresolved)));
      tr.appendChild(tdThreads);

      var tdVerdict = document.createElement("td");
      tdVerdict.setAttribute("data-label", "Independent verdict");
      if (entry.verdict) {
        var lvl = entry.verdict.level || "unknown";
        var vVariant = (lvl === "live-ui-verified" || lvl === "unit-test-verified" || lvl === "benchmark-vetted" || lvl === "oobee-verified" || lvl === "formal-checked") ? "ok" : "danger";
        tdVerdict.appendChild(el("span", "pill pill--" + vVariant, lvl));
        tdVerdict.appendChild(el("div", "cell-secondary", "By " + (entry.verdict.verifierActor || "unknown")));
      } else {
        tdVerdict.appendChild(el("span", "pill pill--neutral", "None"));
      }
      tr.appendChild(tdVerdict);

      var tdStack = document.createElement("td");
      tdStack.setAttribute("data-label", "Stack position");
      var marker = stackMarkerForCR(cr.number, snap.stackDecision);
      tdStack.appendChild(el("span", "pill pill--" + marker.variant, marker.text));
      tr.appendChild(tdStack);

      var tdAction = document.createElement("td");
      tdAction.setAttribute("data-label", "Actions");
      var verifyBtn = el("button", "btn btn--secondary btn--small", "Verify");
      verifyBtn.type = "button";
      verifyBtn.setAttribute("aria-label", "Record verification verdict for CR #" + cr.number);
      verifyBtn.addEventListener("click", function () {
        openVerdictDialog(cr, snap.repo);
      });
      tdAction.appendChild(verifyBtn);
      tr.appendChild(tdAction);

      fragment.appendChild(tr);
    });

    if (tbody) {
      tbody.replaceChildren(fragment);
    }
    applyHashHighlight(false);
  }

  function renderCountersigns(snap) {
    var section = document.getElementById("countersigns-section");
    var countEl = document.getElementById("countersigns-count");
    var tbody = document.getElementById("countersigns-tbody");
    var rows = Array.isArray(snap.countersigns) ? snap.countersigns : [];

    if (!section || !tbody) {
      return;
    }
    if (rows.length === 0) {
      section.hidden = true;
      tbody.replaceChildren();
      return;
    }
    section.hidden = false;
    if (countEl) {
      countEl.textContent = rows.length === 1 ? "1 countersign" : rows.length + " countersigns";
    }

    var fragment = document.createDocumentFragment();
    rows.forEach(function (rec) {
      var tr = document.createElement("tr");
      var th = document.createElement("th");
      th.setAttribute("scope", "row");
      th.className = "mono tabular";
      th.textContent = "#" + rec.crNumber;
      tr.appendChild(th);
      appendDataCell(tr, "Gate", rec.gateName, "mono");
      appendDataCell(tr, "Requested by", rec.requestedBy);
      appendDataCell(tr, "Countersigned by", rec.countersignedBy);
      appendDataCell(tr, "Justification", rec.justification, "cell-wrap");
      appendDataCell(tr, "Verifier proof", rec.verifierProof, "cell-wrap mono");
      fragment.appendChild(tr);
    });
    tbody.replaceChildren(fragment);
  }

  function renderDecisions(snap) {
    var emptyBox = document.getElementById("decisions-empty");
    var tableWrap = document.getElementById("decisions-table-wrap");
    var tbody = document.getElementById("decisions-tbody");
    var countEl = document.getElementById("decisions-count");

    var rows = Array.isArray(snap.decisions) ? snap.decisions : [];
    if (countEl) {
      countEl.textContent = rows.length === 1 ? "1 entry" : rows.length + " entries";
    }

    if (rows.length === 0) {
      if (emptyBox) {
        emptyBox.hidden = false;
      }
      if (tableWrap) {
        tableWrap.hidden = true;
      }
      if (tbody) {
        tbody.replaceChildren();
      }
      return;
    }

    if (emptyBox) {
      emptyBox.hidden = true;
    }
    if (tableWrap) {
      tableWrap.hidden = false;
    }

    var fragment = document.createDocumentFragment();
    rows.forEach(function (row) {
      var tr = document.createElement("tr");

      var th = document.createElement("th");
      th.setAttribute("scope", "row");
      th.className = "mono tabular";
      th.textContent = formatTimestamp(row.timestamp);
      tr.appendChild(th);

      appendDataCell(tr, "Phase", row.phase);
      appendDataCell(tr, "Decision", row.decision, "mono");
      appendDataCell(tr, "Why", row.why, "cell-wrap");
      appendDataCell(tr, "Evidence", row.evidence, "cell-wrap mono");
      appendDataCell(tr, "Result", row.result);

      fragment.appendChild(tr);
    });

    if (tbody) {
      tbody.replaceChildren(fragment);
    }
  }

  function renderReview(matrix) {
    var targetSummary = document.getElementById("review-target-summary");
    var verdictPill = document.getElementById("review-verdict-pill");
    var survivingPill = document.getElementById("review-surviving-count");
    var droppedPill = document.getElementById("review-dropped-count");
    var attentionBox = document.getElementById("review-attention-box");
    var attentionList = document.getElementById("review-attention-list");
    var emptyBox = document.getElementById("review-empty");
    var tableWrap = document.getElementById("review-table-wrap");
    var tbody = document.getElementById("review-tbody");

    if (!matrix || !Array.isArray(matrix.layers) || matrix.layers.length === 0) {
      if (emptyBox) {
        emptyBox.hidden = false;
      }
      if (tableWrap) {
        tableWrap.hidden = true;
      }
      if (attentionBox) {
        attentionBox.hidden = true;
      }
      return;
    }

    if (emptyBox) {
      emptyBox.hidden = true;
    }
    if (tableWrap) {
      tableWrap.hidden = false;
    }
    if (targetSummary) {
      targetSummary.textContent = "Target: " + (matrix.target || "ReleaseManager") + " | Generated " + formatTimestamp(matrix.generatedAt);
    }
    setPill(verdictPill, matrix.overallVerdict || "PASS", verdictVariant(matrix.overallVerdict));
    setPill(survivingPill, (matrix.survivingTotal || 0) + " surviving", (matrix.survivingTotal || 0) > 0 ? "warn" : "ok");
    setPill(droppedPill, (matrix.droppedTotal || 0) + " dropped", "neutral");

    var attn = Array.isArray(matrix.attention) ? matrix.attention : [];
    if (attentionBox && attentionList) {
      if (attn.length > 0) {
        attentionBox.hidden = false;
        var attnFrag = document.createDocumentFragment();
        attn.forEach(function (item) {
          attnFrag.appendChild(el("li", "mono", item));
        });
        attentionList.replaceChildren(attnFrag);
      } else {
        attentionBox.hidden = true;
        attentionList.replaceChildren();
      }
    }

    if (tbody) {
      var frag = document.createDocumentFragment();
      matrix.layers.forEach(function (lr) {
        var tr = document.createElement("tr");
        var th = document.createElement("th");
        th.setAttribute("scope", "row");
        th.className = "mono";
        th.textContent = lr.layer || "-";
        tr.appendChild(th);

        appendPillCell(tr, "Verdict", lr.verdict || "SKIPPED", verdictVariant(lr.verdict));
        var findings = Array.isArray(lr.findings) ? lr.findings : [];
        appendDataCell(tr, "Surviving", String(findings.length), "tabular");
        appendDataCell(tr, "Dropped", String(lr.droppedCount || 0), "tabular");
        var models = Array.isArray(lr.modelsUsed) && lr.modelsUsed.length > 0 ? lr.modelsUsed.join(", ") : "-";
        appendDataCell(tr, "Models", models, "mono");
        appendDataCell(tr, "Duration (ms)", String(lr.durationMs || 0), "tabular");

        var tdSummary = document.createElement("td");
        tdSummary.setAttribute("data-label", "Summary and findings");
        tdSummary.className = "cell-wrap";
        tdSummary.appendChild(el("div", "cell-primary", lr.summary || "-"));
        if (findings.length > 0) {
          var ul = el("ul", "finding-list");
          findings.forEach(function (f) {
            var loc = f.file ? (f.line ? f.file + ":" + f.line + " " : f.file + " ") : "";
            var line = "[" + (f.severity || "info") + "] " + loc + (f.summary || "");
            if (f.reproCommand) {
              line += " (repro: " + f.reproCommand + ")";
            }
            ul.appendChild(el("li", "mono", line));
          });
          tdSummary.appendChild(ul);
        }
        tr.appendChild(tdSummary);
        frag.appendChild(tr);
      });
      tbody.replaceChildren(frag);
    }
  }

  function formatProbeMetrics(probe) {
    var parts = [];
    if (Array.isArray(probe.evidencePaths) && probe.evidencePaths.length > 0) {
      parts.push("Evidence: " + probe.evidencePaths.join(", "));
    }
    if (probe.metrics && typeof probe.metrics === "object") {
      Object.keys(probe.metrics).sort().forEach(function (k) {
        var val = probe.metrics[k];
        if (val !== null && val !== undefined && typeof val !== "object") {
          parts.push(k + "=" + val);
        } else if (Array.isArray(val) && val.length > 0) {
          parts.push(k + "=" + val.join(","));
        }
      });
    }
    return parts.length > 0 ? parts.join(" | ") : "-";
  }

  function renderValidation(report) {
    var targetSummary = document.getElementById("validation-target-summary");
    var verdictPill = document.getElementById("validation-verdict-pill");
    var levelPill = document.getElementById("validation-level-pill");
    var emptyBox = document.getElementById("validate-empty");
    var tableWrap = document.getElementById("validate-table-wrap");
    var tbody = document.getElementById("validate-tbody");

    if (!report || !Array.isArray(report.probes) || report.probes.length === 0) {
      if (emptyBox) {
        emptyBox.hidden = false;
      }
      if (tableWrap) {
        tableWrap.hidden = true;
      }
      return;
    }

    if (emptyBox) {
      emptyBox.hidden = true;
    }
    if (tableWrap) {
      tableWrap.hidden = false;
    }
    if (targetSummary) {
      targetSummary.textContent = "Target: " + (report.targetUrl || "local") + " | ID: " + (report.id || "-") + " | At " + formatTimestamp(report.generatedAt);
    }
    setPill(verdictPill, report.overallVerdict || "PASS", verdictVariant(report.overallVerdict));
    setPill(levelPill, report.overallLevel || "unit-test-verified", report.overallVerdict === "FAIL" ? "danger" : "ok");

    if (tbody) {
      var frag = document.createDocumentFragment();
      report.probes.forEach(function (p) {
        var tr = document.createElement("tr");
        var th = document.createElement("th");
        th.setAttribute("scope", "row");
        th.className = "mono";
        th.textContent = p.name || "-";
        tr.appendChild(th);

        appendDataCell(tr, "Kind", p.kind || "-", "mono");
        appendPillCell(tr, "Verdict", p.verdict || "SKIPPED", verdictVariant(p.verdict));

        var tdSummary = document.createElement("td");
        tdSummary.setAttribute("data-label", "Summary");
        tdSummary.className = "cell-wrap";
        tdSummary.appendChild(el("div", "cell-primary", p.summary || "-"));
        if (p.detail) {
          tdSummary.appendChild(el("div", "cell-secondary", p.detail));
        }
        tr.appendChild(tdSummary);

        appendDataCell(tr, "Evidence and metrics", formatProbeMetrics(p), "cell-wrap mono");
        frag.appendChild(tr);
      });
      tbody.replaceChildren(frag);
    }
  }

  function renderKetchup(briefing) {
    var emptyBox = document.getElementById("ketchup-empty");
    var contentBox = document.getElementById("ketchup-content");
    var statusPill = document.getElementById("ketchup-status-pill");
    var trustPill = document.getElementById("ketchup-trust-pill");
    var summaryEl = document.getElementById("ketchup-summary");
    var decList = document.getElementById("ketchup-decisions-list");
    var linksList = document.getElementById("ketchup-links-list");
    var mermaidEl = document.getElementById("ketchup-mermaid");
    var markdownEl = document.getElementById("ketchup-markdown");

    if (!briefing) {
      if (emptyBox) {
        emptyBox.hidden = false;
      }
      if (contentBox) {
        contentBox.hidden = true;
      }
      return;
    }

    if (emptyBox) {
      emptyBox.hidden = true;
    }
    if (contentBox) {
      contentBox.hidden = false;
    }

    var stVariant = briefing.stackStatus === "READY" || briefing.stackStatus === "COMPLETE" ? "ok"
      : briefing.stackStatus === "BLOCKER" ? "danger" : "warn";
    setPill(statusPill, "Stack: " + (briefing.stackStatus || "UNKNOWN"), stVariant);
    setPill(trustPill, "Trust: " + (briefing.effectiveTrust || "supervised"), "neutral");

    if (summaryEl) {
      summaryEl.textContent = briefing.executiveSummary || "No summary generated.";
    }
    if (decList) {
      var decs = Array.isArray(briefing.pendingDecisions) ? briefing.pendingDecisions : [];
      var decFrag = document.createDocumentFragment();
      if (decs.length === 0) {
        decFrag.appendChild(el("li", null, "No pending CR decisions."));
      } else {
        decs.forEach(function (d) {
          var item = el("li", null);
          item.appendChild(el("strong", null, "CR #" + d.crNumber + ": " + (d.title || "Untitled")));
          item.appendChild(el("div", "cell-secondary", "Recommendation: " + (d.recommendation || "-")));
          item.appendChild(el("div", "cell-secondary", "Explicit risk: " + (d.explicitRisk || "-")));
          decFrag.appendChild(item);
        });
      }
      decList.replaceChildren(decFrag);
    }
    if (linksList) {
      var links = Array.isArray(briefing.proofLinks) ? briefing.proofLinks : [];
      var linkFrag = document.createDocumentFragment();
      if (links.length === 0) {
        linkFrag.appendChild(el("li", null, "No proof links attached."));
      } else {
        links.forEach(function (lnk) {
          linkFrag.appendChild(el("li", null, lnk));
        });
      }
      linksList.replaceChildren(linkFrag);
    }
    if (mermaidEl) {
      mermaidEl.textContent = briefing.mermaidFlow || "";
    }
    if (markdownEl) {
      markdownEl.textContent = briefing.markdown || "";
    }
  }

  function renderFormal(report) {
    var invLine = document.getElementById("formal-invariants-line");
    var verdictPill = document.getElementById("formal-verdict-pill");
    var falsPill = document.getElementById("formal-falsifiability-badge");
    var statesPill = document.getElementById("formal-states-badge");
    var transPill = document.getElementById("formal-transitions-badge");
    var selectEl = document.getElementById("formal-machine-select");
    var emptyBox = document.getElementById("formal-empty");
    var contentBox = document.getElementById("formal-content");
    var ceWrap = document.getElementById("formal-counterexample-wrap");
    var ceList = document.getElementById("formal-counterexample-list");
    var mermaidEl = document.getElementById("formal-mermaid");
    var tlaEl = document.getElementById("formal-tla");

    if (!report || !report.machineName) {
      if (emptyBox) {
        emptyBox.hidden = false;
      }
      if (contentBox) {
        contentBox.hidden = true;
      }
      return;
    }

    if (emptyBox) {
      emptyBox.hidden = true;
    }
    if (contentBox) {
      contentBox.hidden = false;
    }
    if (selectEl && report.machineName) {
      selectEl.value = report.machineName;
    }
    if (invLine) {
      var invs = Array.isArray(report.invariantsChecked) ? report.invariantsChecked.join(", ") : "-";
      var suffix = report.violatedInvariant ? " | Fault invariant falsified: " + report.violatedInvariant : "";
      invLine.textContent = "Machine: " + report.machineName + " | Invariants: " + invs + suffix;
    }
    setPill(verdictPill, report.verdict || "PASS", verdictVariant(report.verdict));
    setPill(
      falsPill,
      report.falsifiabilityOk ? "Falsifiability: verified" : "Falsifiability: unverified",
      report.falsifiabilityOk ? "ok" : "danger"
    );
    setPill(statesPill, (report.statesExplored || 0) + " states", "neutral");
    setPill(transPill, (report.transitionsChecked || 0) + " transitions", "neutral");

    var ceSteps = Array.isArray(report.counterexample) ? report.counterexample : [];
    if (ceWrap && ceList) {
      if (ceSteps.length > 0) {
        ceWrap.hidden = false;
        var ceFrag = document.createDocumentFragment();
        ceSteps.forEach(function (step) {
          ceFrag.appendChild(el("li", null, step));
        });
        ceList.replaceChildren(ceFrag);
      } else {
        ceWrap.hidden = true;
        ceList.replaceChildren();
      }
    }
    if (mermaidEl) {
      mermaidEl.textContent = report.mermaidDiagram || report.mermaid || "";
    }
    if (tlaEl) {
      tlaEl.textContent = report.tlaSpec || report.tla || "";
    }
  }

  function renderEvolve(evo) {
    var summaryLine = document.getElementById("evolve-summary-line");
    var classesPill = document.getElementById("evolve-classes-pill");
    var deletablePill = document.getElementById("evolve-deletable-pill");
    var deletableBox = document.getElementById("evolve-deletable-box");
    var deletableList = document.getElementById("evolve-deletable-list");
    var emptyBox = document.getElementById("evolve-empty");
    var tableWrap = document.getElementById("evolve-table-wrap");
    var tbody = document.getElementById("evolve-tbody");

    if (!evo) {
      if (emptyBox) {
        emptyBox.hidden = false;
      }
      if (tableWrap) {
        tableWrap.hidden = true;
      }
      if (deletableBox) {
        deletableBox.hidden = true;
      }
      return;
    }

    var rows = Array.isArray(evo.enforcementRows) && evo.enforcementRows.length > 0
      ? evo.enforcementRows
      : (Array.isArray(evo.mistakeClasses) ? evo.mistakeClasses : []);
    var classesCount = Array.isArray(evo.mistakeClasses) ? evo.mistakeClasses.length : 0;
    var deletable = Array.isArray(evo.deletableRules) ? evo.deletableRules : [];

    if (summaryLine) {
      summaryLine.textContent = "Scanned " + (evo.decisionsCount || 0) + " decision row(s) and " + (evo.findingsCount || 0) + " review finding(s) at " + formatTimestamp(evo.generatedAt);
    }
    setPill(classesPill, classesCount + " classes", classesCount > 0 ? "ok" : "neutral");
    setPill(deletablePill, deletable.length + " deletable", deletable.length > 0 ? "warn" : "neutral");

    if (deletableBox && deletableList) {
      if (deletable.length > 0) {
        deletableBox.hidden = false;
        var dFrag = document.createDocumentFragment();
        deletable.forEach(function (d) {
          dFrag.appendChild(el("li", "mono", d.mistakeClass + " (" + d.targetFile + ")"));
        });
        deletableList.replaceChildren(dFrag);
      } else {
        deletableBox.hidden = true;
        deletableList.replaceChildren();
      }
    }

    if (rows.length === 0) {
      if (emptyBox) {
        emptyBox.hidden = false;
      }
      if (tableWrap) {
        tableWrap.hidden = true;
      }
      if (tbody) {
        tbody.replaceChildren();
      }
      return;
    }

    if (emptyBox) {
      emptyBox.hidden = true;
    }
    if (tableWrap) {
      tableWrap.hidden = false;
    }

    if (tbody) {
      var frag = document.createDocumentFragment();
      rows.forEach(function (row) {
        var tr = document.createElement("tr");
        var th = document.createElement("th");
        th.setAttribute("scope", "row");
        th.className = "mono";
        th.textContent = row.mistakeClass || "-";
        tr.appendChild(th);

        appendDataCell(tr, "Occurrences", String(row.occurrences || 0), "tabular");
        appendDataCell(tr, "Pyramid level", row.pyramidLevel || "-");
        appendDataCell(tr, "Enforcement type", row.enforcementType || "-", "mono");
        appendDataCell(tr, "Target file", row.targetFile || "-", "mono");

        var stVariant = row.status === "enforced" ? "ok" : row.status === "deletable" ? "warn" : "neutral";
        appendPillCell(tr, "Status", row.status || "active", stVariant);

        var checkText = row.generatedCheck ? row.generatedCheck.split("\n").slice(0, 4).join(" ") : "-";
        appendDataCell(tr, "Generated check", checkText, "cell-wrap mono");
        frag.appendChild(tr);
      });
      tbody.replaceChildren(frag);
    }
  }

  function renderSnapshot(snap) {
    if (!snap) {
      return;
    }
    appState.snapshot = snap;
    appState.loading = false;
    renderTopBar(snap);
    renderGovernance(snap);
    renderQueue(snap);
    renderCountersigns(snap);
    renderDecisions(snap);
    renderReview(snap.latestReview);
    renderValidation(snap.latestValidation);
    renderFormal(snap.latestFormal);
    renderEvolve(snap.latestEvolve);
  }

  async function postJSON(url, body) {
    var res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body || {})
    });
    var text = await res.text();
    var data = {};
    if (text) {
      try {
        data = JSON.parse(text);
      } catch (_) {
        data = { error: text };
      }
    }
    if (!res.ok) {
      var msg = data && data.error ? data.error : "Request failed with status " + res.status;
      throw new Error(msg);
    }
    return data;
  }

  async function fetchJSON(url) {
    var res = await fetch(url, { headers: { Accept: "application/json" } });
    var text = await res.text();
    var data = {};
    if (text) {
      try {
        data = JSON.parse(text);
      } catch (_) {
        data = { error: text };
      }
    }
    if (!res.ok) {
      var msg = data && data.error ? data.error : "Request failed with status " + res.status;
      throw new Error(msg);
    }
    return data;
  }

  async function fetchState() {
    try {
      var snap = await fetchJSON("/api/state");
      appState.transientError = "";
      renderSnapshot(snap);
    } catch (err) {
      appState.loading = false;
      appState.transientError = err.message || "Failed to load dashboard state";
      if (appState.snapshot) {
        renderGovernance(appState.snapshot);
      }
    }
  }

  async function runBusyAction(btnId, busyText, idleText, actionFn) {
    var btn = document.getElementById(btnId);
    if (btn) {
      btn.disabled = true;
      btn.textContent = busyText;
    }
    appState.transientError = "";
    try {
      await actionFn();
    } catch (err) {
      appState.transientError = err.message || "Operation failed";
      if (appState.snapshot) {
        renderGovernance(appState.snapshot);
      }
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.textContent = idleText;
      }
    }
  }

  function handleRefreshClick() {
    runBusyAction("refresh-btn", "Refreshing…", "Refresh", async function () {
      var snap = await postJSON("/api/refresh", {});
      renderSnapshot(snap);
      announce("Stack refreshed");
    });
  }

  function collectReviewExcludeDirs() {
    var excludeEl = document.getElementById("review-exclude-input");
    if (!excludeEl || !excludeEl.value.trim()) {
      return [];
    }
    return excludeEl.value
      .split(",")
      .map(function (s) {
        return s.trim();
      })
      .filter(function (s) {
        return s.length > 0;
      });
  }

  function handleRunReviewClick() {
    runBusyAction("run-review-btn", "Running…", "Run 7-Layer Review", async function () {
      var targetEl = document.getElementById("review-target-input");
      var repoRootEl = document.getElementById("review-repo-root-input");
      var diffEl = document.getElementById("review-diff-input");
      var payload = {};
      if (targetEl && targetEl.value.trim()) {
        payload.target = targetEl.value.trim();
      }
      if (repoRootEl && repoRootEl.value.trim()) {
        payload.repoRoot = repoRootEl.value.trim();
      }
      var excludeDirs = collectReviewExcludeDirs();
      if (excludeDirs.length > 0) {
        payload.excludeDirs = excludeDirs;
      }
      if (diffEl && diffEl.value.trim()) {
        payload.rawDiff = diffEl.value;
      }
      var matrix = await postJSON("/api/review", payload);
      renderReview(matrix);
      await fetchState();
      announce("7-layer review completed");
    });
  }

  function runScanLocalChanges(triggerBtnId, idleText) {
    selectTab("review", false);
    runBusyAction(triggerBtnId, "Scanning…", idleText, async function () {
      var targetEl = document.getElementById("review-target-input");
      var repoRootEl = document.getElementById("review-repo-root-input");
      var payload = { scanLocalChanges: true };
      if (targetEl && targetEl.value.trim()) {
        payload.target = targetEl.value.trim();
      }
      if (repoRootEl && repoRootEl.value.trim()) {
        payload.repoRoot = repoRootEl.value.trim();
      }
      var excludeDirs = collectReviewExcludeDirs();
      if (excludeDirs.length > 0) {
        payload.excludeDirs = excludeDirs;
      }
      var matrix = await postJSON("/api/review", payload);
      renderReview(matrix);
      await fetchState();
      announce("Local git changes scanned");
    });
  }

  function handleRunValidateClick() {
    runBusyAction("run-validate-btn", "Validating…", "Refresh Validation", async function () {
      var urlEl = document.getElementById("validate-url-input");
      var payload = {};
      if (urlEl && urlEl.value.trim()) {
        payload.targetUrl = urlEl.value.trim();
      }
      var report = await postJSON("/api/validate", payload);
      renderValidation(report);
      await fetchState();
      announce("Validation probes updated");
    });
  }

  function handleLoadKetchupClick() {
    runBusyAction("load-ketchup-btn", "Loading…", "Load Ketchup Briefing", async function () {
      var briefing = await fetchJSON("/api/ketchup");
      appState.ketchup = briefing;
      renderKetchup(briefing);
      announce("Ketchup briefing loaded");
    });
  }

  function handleRunFormalClick() {
    runBusyAction("run-formal-btn", "Checking…", "Run Formal Check", async function () {
      var selectEl = document.getElementById("formal-machine-select");
      var machine = selectEl ? selectEl.value : "release-stack";
      var report = await postJSON("/api/formal", { machine: machine });
      renderFormal(report);
      await fetchState();
      announce("Formal model check completed");
    });
  }

  function handleRunEvolveClick() {
    runBusyAction("run-evolve-btn", "Mining…", "Run /correct Miner", async function () {
      var evo = await postJSON("/api/evolve", {});
      renderEvolve(evo);
      await fetchState();
      announce("Self-evolution miner completed");
    });
  }

  async function handleTrustSelect(mode) {
    var actor = getOperatorActor();
    appState.transientError = "";
    try {
      await postJSON("/api/trust", {
        mode: mode,
        actor: actor,
        reason: "Updated from ReleaseManager Web Console"
      });
      await fetchState();
      announce("Trust mode set to " + mode);
    } catch (err) {
      appState.transientError = err.message || "Failed to update trust mode";
      if (appState.snapshot) {
        renderGovernance(appState.snapshot);
      }
    }
  }

  function openAndonDialog() {
    var dlg = document.getElementById("andon-dialog");
    if (!dlg) {
      return;
    }
    var active = Boolean(appState.snapshot && appState.snapshot.andon && appState.snapshot.andon.active);
    var titleEl = document.getElementById("andon-dialog-title");
    var descEl = document.getElementById("andon-dialog-desc");
    var raiseFields = document.getElementById("andon-raise-fields");
    var clearFields = document.getElementById("andon-clear-fields");
    var submitBtn = document.getElementById("andon-submit-btn");
    var errEl = document.getElementById("andon-form-error");

    if (errEl) {
      errEl.textContent = "";
    }
    if (active) {
      if (titleEl) {
        titleEl.textContent = "Clear global Andon cord";
      }
      if (descEl) {
        descEl.textContent = "Confirm root-cause remediation before resuming automated builds and merges.";
      }
      if (raiseFields) {
        raiseFields.hidden = true;
      }
      if (clearFields) {
        clearFields.hidden = false;
      }
      if (submitBtn) {
        submitBtn.textContent = "Clear Andon";
        submitBtn.className = "btn btn--primary";
      }
      var clearActor = document.getElementById("andon-clear-actor");
      if (clearActor && !clearActor.value.trim()) {
        clearActor.value = getOperatorActor();
      }
    } else {
      if (titleEl) {
        titleEl.textContent = "Raise global Andon cord";
      }
      if (descEl) {
        descEl.textContent = "Stopping the line halts new agent spawns, automated builds, and merges until cleared.";
      }
      if (raiseFields) {
        raiseFields.hidden = false;
      }
      if (clearFields) {
        clearFields.hidden = true;
      }
      if (submitBtn) {
        submitBtn.textContent = "Stop the line";
        submitBtn.className = "btn btn--danger";
      }
      var raisedBy = document.getElementById("andon-raised-by");
      if (raisedBy && !raisedBy.value.trim()) {
        raisedBy.value = getOperatorActor();
      }
    }

    dlg.showModal();
  }

  async function submitAndonForm(e) {
    e.preventDefault();
    var dlg = document.getElementById("andon-dialog");
    var errEl = document.getElementById("andon-form-error");
    var submitBtn = document.getElementById("andon-submit-btn");
    var active = Boolean(appState.snapshot && appState.snapshot.andon && appState.snapshot.andon.active);

    if (errEl) {
      errEl.textContent = "";
    }
    if (submitBtn) {
      submitBtn.disabled = true;
    }

    try {
      var snap;
      if (active) {
        var actor = document.getElementById("andon-clear-actor").value.trim();
        var clearReason = document.getElementById("andon-clear-reason").value.trim();
        if (!actor) {
          throw new Error("Cleared by actor is required.");
        }
        snap = await postJSON("/api/andon/clear", {
          actor: actor,
          reason: clearReason || "Root cause verified and cleared"
        });
      } else {
        var reason = document.getElementById("andon-reason").value.trim();
        var raisedBy = document.getElementById("andon-raised-by").value.trim();
        var agentId = document.getElementById("andon-agent-id").value.trim();
        if (!reason) {
          throw new Error("Reason is required to raise Andon.");
        }
        if (!raisedBy) {
          throw new Error("Raised by actor is required.");
        }
        snap = await postJSON("/api/andon/raise", {
          reason: reason,
          raisedBy: raisedBy,
          agentId: agentId
        });
      }
      renderSnapshot(snap);
      if (dlg) {
        dlg.close("submitted");
      }
    } catch (err) {
      if (errEl) {
        errEl.textContent = err.message || "Andon update failed";
      }
    } finally {
      if (submitBtn) {
        submitBtn.disabled = false;
      }
    }
  }

  function openVerdictDialog(cr, repo) {
    var dlg = document.getElementById("verdict-dialog");
    if (!dlg) {
      return;
    }
    var errEl = document.getElementById("verdict-form-error");
    if (errEl) {
      errEl.textContent = "";
    }
    document.querySelectorAll("#verdict-form .input[aria-invalid]").forEach(function (inp) {
      inp.removeAttribute("aria-invalid");
    });

    var effectiveRepo = repo || (appState.snapshot && appState.snapshot.repo) || null;
    if (effectiveRepo) {
      document.getElementById("v-forge").value = effectiveRepo.forge || "github";
      document.getElementById("v-host").value = effectiveRepo.host || "github.ibm.com";
      document.getElementById("v-namespace").value = effectiveRepo.namespace || "";
      document.getElementById("v-repo").value = effectiveRepo.name || "";
    }

    if (cr) {
      document.getElementById("v-cr").value = String(cr.number || "");
      document.getElementById("v-head-sha").value = cr.headSha || "";
      document.getElementById("v-patch-id").value = cr.patchId || cr.headSha || "";
      document.getElementById("v-author").value = cr.author || "";
    }
    var verifierInput = document.getElementById("v-verifier");
    if (verifierInput && !verifierInput.value.trim()) {
      verifierInput.value = getOperatorActor();
    }

    dlg.showModal();
  }

  async function submitVerdictForm(e) {
    e.preventDefault();
    var dlg = document.getElementById("verdict-dialog");
    var errEl = document.getElementById("verdict-form-error");
    var submitBtn = document.getElementById("verdict-submit-btn");
    if (errEl) {
      errEl.textContent = "";
    }
    if (submitBtn) {
      submitBtn.disabled = true;
    }

    try {
      var crNumber = Number(document.getElementById("v-cr").value);
      var rawEvidence = document.getElementById("v-evidence").value.trim();
      var evidencePaths = rawEvidence
        ? rawEvidence.split(",").map(function (s) { return s.trim(); }).filter(Boolean)
        : [];

      var payload = {
        repo: {
          forge: document.getElementById("v-forge").value.trim(),
          host: document.getElementById("v-host").value.trim(),
          namespace: document.getElementById("v-namespace").value.trim(),
          name: document.getElementById("v-repo").value.trim()
        },
        crNumber: crNumber,
        headSha: document.getElementById("v-head-sha").value.trim(),
        patchId: document.getElementById("v-patch-id").value.trim(),
        level: document.getElementById("v-level").value,
        verifierActor: document.getElementById("v-verifier").value.trim(),
        verifierModel: document.getElementById("v-model").value.trim(),
        authorActor: document.getElementById("v-author").value.trim(),
        summary: document.getElementById("v-summary").value.trim(),
        evidencePaths: evidencePaths
      };

      if (!payload.verifierActor) {
        throw new Error("Verifier actor is required.");
      }
      if (!payload.authorActor) {
        throw new Error("Author actor is required.");
      }
      if (payload.verifierActor.toLowerCase() === payload.authorActor.toLowerCase()) {
        throw new Error("Segregation of duties violation: verifier actor cannot match author actor.");
      }

      await postJSON("/api/verdicts", payload);
      await fetchState();
      if (dlg) {
        dlg.close("submitted");
      }
      announce("Verification verdict saved");
    } catch (err) {
      if (errEl) {
        errEl.textContent = err.message || "Failed to record verdict";
      }
      var verifierEl = document.getElementById("v-verifier");
      if (verifierEl && /segregation/i.test(err.message || "")) {
        verifierEl.setAttribute("aria-invalid", "true");
        verifierEl.focus();
      }
    } finally {
      if (submitBtn) {
        submitBtn.disabled = false;
      }
    }
  }

  function connectSSE() {
    var indicator = document.getElementById("sse-indicator");
    if (appState.sse) {
      appState.sse.close();
      appState.sse = null;
    }
    if (appState.reconnectTimer) {
      clearTimeout(appState.reconnectTimer);
      appState.reconnectTimer = null;
    }

    var es = new EventSource("/api/events");
    appState.sse = es;

    es.addEventListener("open", function () {
      setPill(indicator, "Live", "ok");
    });

    es.addEventListener("state", function (event) {
      setPill(indicator, "Live", "ok");
      try {
        var parsed = JSON.parse(event.data);
        var snap = parsed && parsed.payload ? parsed.payload : parsed;
        renderSnapshot(snap);
      } catch (_) {
      }
    });

    es.addEventListener("error", function () {
      setPill(indicator, "Reconnecting", "warn");
      if (es.readyState === EventSource.CLOSED) {
        appState.reconnectTimer = setTimeout(connectSSE, 3000);
      }
    });
  }

  function bindClick(id, fn) {
    var node = document.getElementById(id);
    if (node) {
      node.addEventListener("click", fn);
    }
  }

  function boot() {
    setupThemeToggle();
    setupDialogDismissFallback();
    setupTabs();

    bindClick("refresh-btn", handleRefreshClick);
    bindClick("quick-local-scan-btn", function () {
      runScanLocalChanges("quick-local-scan-btn", "Scan Local Changes");
    });
    bindClick("scan-local-btn", function () {
      runScanLocalChanges("scan-local-btn", "Scan Current Local Changes");
    });
    bindClick("run-review-btn", handleRunReviewClick);
    bindClick("run-validate-btn", handleRunValidateClick);
    bindClick("load-ketchup-btn", handleLoadKetchupClick);
    bindClick("run-formal-btn", handleRunFormalClick);
    bindClick("run-evolve-btn", handleRunEvolveClick);
    bindClick("andon-trigger", openAndonDialog);
    bindClick("andon-banner-clear", openAndonDialog);
    bindClick("andon-close-btn", function () {
      document.getElementById("andon-dialog").close("cancel");
    });
    bindClick("andon-cancel-btn", function () {
      document.getElementById("andon-dialog").close("cancel");
    });

    var andonForm = document.getElementById("andon-form");
    if (andonForm) {
      andonForm.addEventListener("submit", submitAndonForm);
    }

    bindClick("open-verdict-btn", function () {
      openVerdictDialog(null, null);
    });
    bindClick("verdict-close-btn", function () {
      document.getElementById("verdict-dialog").close("cancel");
    });
    bindClick("verdict-cancel-btn", function () {
      document.getElementById("verdict-dialog").close("cancel");
    });

    var verdictForm = document.getElementById("verdict-form");
    if (verdictForm) {
      verdictForm.addEventListener("submit", submitVerdictForm);
    }

    document.querySelectorAll(".trust-btn[data-trust-mode]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        handleTrustSelect(btn.getAttribute("data-trust-mode"));
      });
    });

    window.addEventListener("hashchange", function () {
      applyHashHighlight(true);
    });

    fetchState();
    connectSSE();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
