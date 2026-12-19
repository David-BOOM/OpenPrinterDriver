"use strict";

(() => {
  const MAX_UPLOAD_BYTES = 256 * 1024 * 1024;
  const SVG_NS = "http://www.w3.org/2000/svg";

  const state = {
    view: "printers",
    daemon: null,
    printers: [],
    printersLoaded: false,
    printersError: null,
    jobs: [],
    jobsLoaded: false,
    jobsError: null,
    diagnostics: null,
    diagnosticsLoaded: false,
    diagnosticsError: null,
    discoverCandidates: [],
    discoverScanned: false,
    selectedFile: null,
    previewImage: null,
    previewText: "",
    activeModal: null,
    lastFocusEl: null,
    quirksPrinterId: null,
    retrustPrinterId: null,
    sse: null,
    sseBackoffMs: 1000,
    sseTimer: null,
  };

  // --- Safe DOM builders (strict createElement + textContent only; zero raw HTML parsing) ---
  function el(tag, attrs, children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === undefined || v === null || v === false) continue;
        if (k === "class") node.className = v;
        else if (k === "text") node.textContent = String(v);
        else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2), v);
        else if (v === true) node.setAttribute(k, "");
        else node.setAttribute(k, String(v));
      }
    }
    if (children) {
      for (const child of Array.isArray(children) ? children : [children]) {
        if (child === undefined || child === null || child === false) continue;
        node.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
      }
    }
    return node;
  }

  function svgIcon(paths, size = 14) {
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("width", String(size));
    svg.setAttribute("height", String(size));
    svg.setAttribute("aria-hidden", "true");
    for (const d of paths) {
      const p = document.createElementNS(SVG_NS, "path");
      p.setAttribute("d", d);
      p.setAttribute("fill", "none");
      p.setAttribute("stroke", "currentColor");
      p.setAttribute("stroke-width", "2");
      p.setAttribute("stroke-linecap", "round");
      p.setAttribute("stroke-linejoin", "round");
      svg.appendChild(p);
    }
    return svg;
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  // --- Theme toggle ---
  function initTheme() {
    try {
      const saved = window.localStorage.getItem("opd-theme");
      if (saved === "light" || saved === "dark") {
        document.documentElement.setAttribute("data-theme", saved);
      }
    } catch (_) {}
    updateThemeLabel();
  }

  function toggleTheme() {
    const cur = document.documentElement.getAttribute("data-theme");
    const prefersDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
    let next;
    if (cur === "dark") next = "light";
    else if (cur === "light") next = "dark";
    else next = prefersDark ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    try {
      window.localStorage.setItem("opd-theme", next);
    } catch (_) {}
    updateThemeLabel();
    renderPreviewCanvas();
  }

  function updateThemeLabel() {
    const cur = document.documentElement.getAttribute("data-theme");
    const lbl = document.getElementById("theme-toggle-label");
    if (lbl) lbl.textContent = cur === "dark" ? "Light" : cur === "light" ? "Dark" : "Theme";
  }

  // --- HTTP API client ---
  async function apiFetch(path, opts = {}) {
    const headers = Object.assign({ Accept: "application/json" }, opts.headers || {});
    const res = await fetch(path, Object.assign({}, opts, { credentials: "same-origin", headers }));
    if (res.status === 401) {
      document.getElementById("auth-banner").classList.remove("hidden");
      throw { code: "unauthorized", message: "Authentication required.", hint: "Run openprinterd run --open-ui." };
    }
    document.getElementById("auth-banner").classList.add("hidden");
    const text = await res.text();
    let data = {};
    if (text) {
      try {
        data = JSON.parse(text);
      } catch (_) {
        data = {};
      }
    }
    if (!res.ok) {
      const errObj = data && data.error ? data.error : { code: "http_" + res.status, message: "Request failed (" + res.status + ")." };
      throw errObj;
    }
    return data;
  }

  function formatErrorText(err) {
    if (!err) return "An unexpected error occurred.";
    const parts = [];
    if (err.message) parts.push(err.message);
    if (err.cause) parts.push(err.cause);
    if (err.hint) parts.push("Fix: " + err.hint);
    return parts.join(" ") || String(err);
  }

  // --- Toasts ---
  function showToast(level, title, message, action) {
    const region = document.getElementById("toast-region");
    const body = el("div", null, [
      el("span", { class: "toast-title", text: title }),
      message ? el("span", { class: "toast-msg", text: message }) : null,
      action ? el("button", { type: "button", class: "btn btn-sm btn-secondary", text: action.label, onclick: () => { action.onClick(); toast.remove(); } }) : null,
    ]);
    const closeBtn = el("button", { type: "button", class: "btn btn-ghost btn-sm", "aria-label": "Dismiss notification", text: "Close", onclick: () => toast.remove() });
    const toast = el("div", { class: "toast toast-" + (level || "info"), role: "status" }, [body, closeBtn]);
    region.appendChild(toast);
    window.setTimeout(() => { if (toast.parentNode) toast.remove(); }, 6500);
  }

  // --- Navigation ---
  function switchView(viewName) {
    state.view = viewName;
    for (const btn of document.querySelectorAll(".nav-item")) {
      const active = btn.getAttribute("data-view") === viewName;
      btn.classList.toggle("active", active);
      if (active) btn.setAttribute("aria-current", "page");
      else btn.removeAttribute("aria-current");
    }
    for (const sec of document.querySelectorAll(".view-section")) {
      sec.classList.toggle("hidden", sec.id !== "view-" + viewName);
    }
    if (viewName === "diagnostics" && !state.diagnosticsLoaded) {
      loadDiagnostics();
    }
    if (viewName === "direct-print") {
      syncDirectPrintPrinterSelect();
      renderPreviewCanvas();
    }
  }

  // --- Modals & Accessibility (Esc closes + restores focus) ---
  function openModal(id, triggerEl) {
    state.lastFocusEl = triggerEl || document.activeElement;
    state.activeModal = id;
    const modal = document.getElementById(id);
    if (!modal) return;
    modal.classList.remove("hidden");
    const first = modal.querySelector("button, input, select, [tabindex]:not([tabindex='-1'])");
    if (first) first.focus();
  }

  function closeModal(id) {
    const modal = document.getElementById(id);
    if (modal) modal.classList.add("hidden");
    if (state.activeModal === id) state.activeModal = null;
    if (state.lastFocusEl && typeof state.lastFocusEl.focus === "function") {
      state.lastFocusEl.focus();
      state.lastFocusEl = null;
    }
  }

  // --- Status badge helper (distinct SVG icon + text for colorblind accessibility) ---
  function statusBadge(printerState) {
    const map = {
      ready: { cls: "badge-ready", label: "Ready", icon: ["M20 6L9 17l-5-5"] },
      sleeping: { cls: "badge-sleeping", label: "Sleeping", icon: ["M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"] },
      busy: { cls: "badge-relocating", label: "Printing", icon: ["M12 2v4M12 18v4M4.93 4.93l2.83 2.83M16.24 16.24l2.83 2.83"] },
      attention: { cls: "badge-attention", label: "Attention", icon: ["M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z", "M12 9v4M12 17h.01"] },
      offline: { cls: "badge-blocked", label: "Offline", icon: ["M18 6L6 18M6 6l12 12"] },
      relocating: { cls: "badge-relocating", label: "Relocating", icon: ["M23 4v6h-6M1 20v-6h6", "M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"] },
      cert_mismatch_paused: { cls: "badge-blocked", label: "Cert Changed", icon: ["M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z", "M12 8v4M12 16h.01"] },
    };
    const spec = map[printerState] || { cls: "badge-neutral", label: printerState || "Unknown", icon: ["M12 12h.01"] };
    return el("span", { class: "badge " + spec.cls }, [svgIcon(spec.icon, 13), el("span", { text: spec.label })]);
  }

  function supplyColorClass(supply) {
    const n = (supply.name || "").toLowerCase();
    if (supply.level >= 0 && supply.level <= 15) return "supply-low";
    if (n.includes("cyan") || n === "c") return "supply-cyan";
    if (n.includes("magenta") || n === "m") return "supply-magenta";
    if (n.includes("yellow") || n === "y") return "supply-yellow";
    if (n.includes("black") || n === "k") return "supply-black";
    return "";
  }

  function renderSupplies(supplies) {
    if (!supplies || supplies.length === 0) return null;
    const items = supplies.map((s) => {
      const label = el("span", { class: "supply-label", title: s.name, text: s.name || "Supply" });
      if (s.level === -1) {
        return el("div", { class: "supply-item" }, [label, el("span", { class: "mono muted-text", text: "N/A" })]);
      }
      if (s.level === -2) {
        return el("div", { class: "supply-item" }, [label, el("span", { class: "mono muted-text", text: "Unknown" })]);
      }
      if (s.level === -3) {
        return el("div", { class: "supply-item" }, [label, el("span", { class: "badge badge-ready", text: "OK" })]);
      }
      const pct = Math.max(0, Math.min(100, Number(s.level) || 0));
      const meter = el("progress", {
        class: "supply-meter " + supplyColorClass(s),
        value: String(pct),
        max: "100",
        "aria-label": (s.name || "Supply") + " " + pct + "%",
      });
      return el("div", { class: "supply-item" }, [label, meter, el("span", { class: "mono", text: pct + "%" })]);
    });
    return el("div", { class: "supplies-grid" }, items);
  }

  // --- Data loaders ---
  async function loadAll() {
    await Promise.all([loadDaemonHealth(), loadPrinters(), loadJobs()]);
  }

  async function loadDaemonHealth() {
    try {
      const data = await apiFetch("/api/health");
      state.daemon = data;
      renderDaemonStatus();
      updatePDFNotice();
    } catch (_) {
      // Handled by auth banner or SSE reconnect banner.
    }
  }

  async function loadPrinters() {
    state.printersError = null;
    try {
      const data = await apiFetch("/api/printers");
      state.printers = Array.isArray(data.printers) ? data.printers : [];
      state.printersLoaded = true;
    } catch (err) {
      state.printersError = err;
      state.printersLoaded = true;
    }
    renderPrinters();
    syncDirectPrintPrinterSelect();
    renderUrgentAlerts();
  }

  async function loadJobs() {
    state.jobsError = null;
    try {
      const data = await apiFetch("/api/jobs");
      state.jobs = Array.isArray(data.jobs) ? data.jobs : [];
      state.jobsLoaded = true;
    } catch (err) {
      state.jobsError = err;
      state.jobsLoaded = true;
    }
    renderJobs();
    renderUrgentAlerts();
  }

  async function loadDiagnostics() {
    state.diagnosticsError = null;
    renderDiagnosticsLoading();
    try {
      const data = await apiFetch("/api/diagnostics");
      state.diagnostics = data;
      state.diagnosticsLoaded = true;
    } catch (err) {
      state.diagnosticsError = err;
      state.diagnosticsLoaded = true;
    }
    renderDiagnostics();
  }

  // --- Renderers ---
  function renderDaemonStatus() {
    const pill = document.getElementById("daemon-status-pill");
    const txt = document.getElementById("daemon-status-text");
    if (!pill || !txt || !state.daemon) return;
    const mark = pill.querySelector(".status-mark");
    const ippPort = state.daemon.ipp_port || 16310;
    const ok = state.daemon.ipp_listening !== false;
    txt.textContent = "Loopback IPP :" + ippPort + (ok ? " OK" : " Stopped");
    if (mark) {
      mark.className = "status-mark " + (ok ? "status-mark-ok" : "status-mark-warn");
    }
  }

  function renderUrgentAlerts() {
    const host = document.getElementById("urgent-alerts");
    clearNode(host);
    for (const p of state.printers) {
      if (p.health && p.health.state === "cert_mismatch_paused") {
        host.appendChild(el("div", { class: "inline-banner banner-error" }, [
          el("span", { text: "Security pause: TLS certificate changed for " + p.display_name + ". Verify the new fingerprint to resume printing." }),
          el("button", { type: "button", class: "btn btn-sm btn-danger", text: "Verify Certificate", onclick: (e) => openRetrustModal(p, e.currentTarget) }),
        ]));
      }
    }
    for (const j of state.jobs) {
      if (j.state === "paused_attention") {
        host.appendChild(el("div", { class: "inline-banner banner-warning" }, [
          el("span", { text: (j.printer_name || j.printer_id) + ": " + (j.state_message || "Printer needs attention to resume printing.") }),
          el("button", { type: "button", class: "btn btn-sm btn-secondary", text: "View Jobs", onclick: () => switchView("jobs") }),
        ]));
      }
    }
  }

  function renderPrinters() {
    document.getElementById("nav-printers-count").textContent = String(state.printers.length);
    const errBox = document.getElementById("printers-error");
    const container = document.getElementById("printers-container");
    clearNode(container);

    if (state.printersError) {
      clearNode(errBox);
      errBox.appendChild(el("span", { text: formatErrorText(state.printersError) }));
      errBox.appendChild(el("button", { type: "button", class: "btn btn-sm btn-secondary", text: "Retry", onclick: loadPrinters }));
      errBox.classList.remove("hidden");
    } else {
      errBox.classList.add("hidden");
    }

    if (!state.printersLoaded) {
      container.appendChild(el("div", { class: "stack-list" }, [
        el("p", { class: "muted-text", text: "Checking printer health..." }),
        el("div", { class: "skeleton-row" }, [el("div", { class: "skeleton-bar w-40" }), el("div", { class: "skeleton-bar w-70" })]),
        el("div", { class: "skeleton-row" }, [el("div", { class: "skeleton-bar w-40" }), el("div", { class: "skeleton-bar w-70" })]),
      ]));
      return;
    }

    if (state.printers.length === 0) {
      container.appendChild(el("div", { class: "empty-state" }, [
        el("div", { class: "empty-state-icon" }, [
          svgIcon(["M6 9V4h12v5M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2", "M6 14h12v6H6z"], 36),
        ]),
        el("h2", { text: "No printers paired yet" }),
        el("p", { text: "Scan your local network to discover IPP Everywhere, AirPrint, Mopria, or RAW 9100 printers. Printers are never added automatically without your approval." }),
        el("div", { class: "empty-state-actions" }, [
          el("button", { type: "button", class: "btn btn-primary", text: "Scan Local Network", onclick: (e) => { openModal("modal-add-printer", e.currentTarget); runDiscover(); } }),
          el("button", { type: "button", class: "btn btn-secondary", text: "Add by IP Address", onclick: (e) => { openModal("modal-add-printer", e.currentTarget); document.getElementById("probe-host").focus(); } }),
        ]),
      ]));
      return;
    }

    const list = el("div", { class: "stack-list" });
    for (const p of state.printers) {
      const h = p.health || { state: "ready" };
      const epHost = p.active_endpoint ? (p.active_endpoint.host + ":" + p.active_endpoint.port) : (p.endpoints && p.endpoints[0] ? p.endpoints[0].host : "No endpoint");
      const queueBadge = p.os_queue_active
        ? el("span", { class: "badge badge-ready", text: "OS Queue: " + (p.os_queue_name || "Active") })
        : el("span", { class: "badge badge-neutral", text: "OS Queue: Not installed" });

      const top = el("div", { class: "row-top" }, [
        el("div", { class: "row-title-group" }, [
          el("span", { class: "printer-name", title: p.display_name, text: p.display_name }),
          statusBadge(h.state),
        ]),
        el("span", { class: "mono muted-text", text: epHost }),
      ]);

      const metaItems = [
        queueBadge,
        p.tier_label ? el("span", { text: p.tier_label }) : null,
        h.summary ? el("span", { text: h.summary }) : null,
        p.pinned_spki ? el("span", { class: "mono", title: "Pinned IPPS SPKI: " + p.pinned_spki, text: "SPKI " + p.pinned_spki.slice(0, 12) + "..." }) : null,
      ];
      const meta = el("div", { class: "row-meta" }, metaItems);
      const supplies = renderSupplies(h.supplies);

      const actions = el("div", { class: "row-actions" }, [
        el("button", { type: "button", class: "btn btn-sm btn-primary", text: "Print Test Page", onclick: (e) => triggerTestPage(p, e.currentTarget) }),
        el("button", { type: "button", class: "btn btn-sm btn-secondary", text: "Direct Print", onclick: () => { switchView("direct-print"); document.getElementById("dp-printer").value = p.id; updatePDFNotice(); } }),
        p.os_queue_active
          ? el("button", { type: "button", class: "btn btn-sm btn-secondary", text: "Remove OS Queue", onclick: (e) => uninstallQueue(p, e.currentTarget) })
          : el("button", { type: "button", class: "btn btn-sm btn-secondary", text: "Add OS Queue", onclick: (e) => installQueue(p, e.currentTarget) }),
        el("button", { type: "button", class: "btn btn-sm btn-ghost", text: "Quirks", onclick: (e) => openQuirksModal(p, e.currentTarget) }),
        h.state === "cert_mismatch_paused"
          ? el("button", { type: "button", class: "btn btn-sm btn-danger", text: "Verify Certificate", onclick: (e) => openRetrustModal(p, e.currentTarget) })
          : null,
        el("button", { type: "button", class: "btn btn-sm btn-danger-outline", text: "Unpair", onclick: (e) => unpairPrinter(p, e.currentTarget) }),
      ]);

      list.appendChild(el("article", { class: "printer-row" }, [top, meta, supplies, actions]));
    }
    container.appendChild(list);
  }

  async function triggerTestPage(printer, btn) {
    btn.disabled = true;
    btn.setAttribute("aria-busy", "true");
    try {
      await apiFetch("/api/printers/" + encodeURIComponent(printer.id) + "/test-page", { method: "POST" });
      showToast("success", "Test page queued", "Sent diagnostic page to " + printer.display_name, { label: "View Jobs", onClick: () => switchView("jobs") });
      loadJobs();
    } catch (err) {
      showToast("error", "Test page failed", formatErrorText(err));
    } finally {
      btn.disabled = false;
      btn.removeAttribute("aria-busy");
    }
  }

  async function installQueue(printer, btn) {
    btn.disabled = true;
    btn.setAttribute("aria-busy", "true");
    try {
      await apiFetch("/api/printers/" + encodeURIComponent(printer.id) + "/queue", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      });
      await loadPrinters();
      if (state.diagnosticsLoaded) loadDiagnostics();
    } catch (err) {
      showToast("error", "Could not create OS queue", formatErrorText(err));
    } finally {
      btn.disabled = false;
      btn.removeAttribute("aria-busy");
    }
  }

  async function uninstallQueue(printer, btn) {
    btn.disabled = true;
    btn.setAttribute("aria-busy", "true");
    try {
      await apiFetch("/api/printers/" + encodeURIComponent(printer.id) + "/queue", { method: "DELETE" });
      await loadPrinters();
      if (state.diagnosticsLoaded) loadDiagnostics();
    } catch (err) {
      showToast("error", "Could not remove OS queue", formatErrorText(err));
    } finally {
      btn.disabled = false;
      btn.removeAttribute("aria-busy");
    }
  }

  async function unpairPrinter(printer, btn) {
    if (!window.confirm("Unpair " + printer.display_name + "? If OpenPrinterDriver created an OS print queue for it, that queue will also be removed cleanly.")) {
      return;
    }
    btn.disabled = true;
    try {
      await apiFetch("/api/printers/" + encodeURIComponent(printer.id), { method: "DELETE" });
      await loadPrinters();
    } catch (err) {
      showToast("error", "Unpair failed", formatErrorText(err));
      btn.disabled = false;
    }
  }

  // --- Add Printer Wizard ---
  async function runDiscover() {
    const status = document.getElementById("discover-status");
    const errBox = document.getElementById("discover-error");
    const results = document.getElementById("discover-results");
    errBox.classList.add("hidden");
    status.textContent = "Scanning mDNS, WS-Discovery, and ARP...";
    clearNode(results);
    results.appendChild(el("div", { class: "skeleton-row" }, [el("div", { class: "skeleton-bar w-40" }), el("div", { class: "skeleton-bar w-70" })]));

    try {
      const data = await apiFetch("/api/printers/discover", { method: "POST" });
      state.discoverCandidates = Array.isArray(data.candidates) ? data.candidates : [];
      state.discoverScanned = true;
      status.textContent = "Found " + state.discoverCandidates.length + " network printer(s).";
      renderDiscoverCandidates(data.warnings || []);
    } catch (err) {
      status.textContent = "";
      errBox.textContent = formatErrorText(err);
      errBox.classList.remove("hidden");
      clearNode(results);
    }
  }

  async function runProbe(e) {
    e.preventDefault();
    const hostInput = document.getElementById("probe-host");
    const portInput = document.getElementById("probe-port");
    const errBox = document.getElementById("discover-error");
    const btn = document.getElementById("btn-run-probe");
    errBox.classList.add("hidden");

    const host = hostInput.value.trim();
    const port = parseInt(portInput.value, 10) || 631;
    if (!host) {
      errBox.textContent = "Enter the printer's local IP address (for example, 192.168.1.50).";
      errBox.classList.remove("hidden");
      hostInput.focus();
      return;
    }

    btn.disabled = true;
    btn.setAttribute("aria-busy", "true");
    try {
      const data = await apiFetch("/api/printers/probe", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ host, port }),
      });
      if (data.candidate) {
        const existsIdx = state.discoverCandidates.findIndex((c) => c.id === data.candidate.id);
        if (existsIdx >= 0) state.discoverCandidates[existsIdx] = data.candidate;
        else state.discoverCandidates.unshift(data.candidate);
        state.discoverScanned = true;
        renderDiscoverCandidates([]);
      }
    } catch (err) {
      errBox.textContent = formatErrorText(err);
      errBox.classList.remove("hidden");
    } finally {
      btn.disabled = false;
      btn.removeAttribute("aria-busy");
    }
  }

  function renderDiscoverCandidates(warnings) {
    const results = document.getElementById("discover-results");
    clearNode(results);

    for (const w of warnings) {
      results.appendChild(el("div", { class: "inline-banner banner-warning", text: w }));
    }

    if (state.discoverCandidates.length === 0) {
      results.appendChild(el("div", { class: "empty-state" }, [
        el("h3", { text: "No network printers found yet" }),
        el("p", { text: "Try probing your printer's IP address above, or check these quick items:" }),
        el("ul", { class: "checklist" }, [
          el("li", { text: "Confirm your computer and printer are on the same Wi-Fi/LAN subnet (some routers isolate Guest Wi-Fi)." }),
          el("li", { text: "On Windows, ensure your network profile is set to Private rather than Public so mDNS UDP 5353 is allowed." }),
          el("li", { text: "Wake the printer from deep sleep and click Scan Local Network again." }),
        ]),
      ]));
      return;
    }

    const list = el("div", { class: "stack-list" });
    for (const c of state.discoverCandidates) {
      const epText = (c.endpoints || []).map((ep) => ep.transport + "://" + ep.host + ":" + ep.port).join(" · ");
      const tierCls = c.tier >= 3 ? "badge-attention" : "badge-ready";
      const header = el("div", { class: "row-top" }, [
        el("div", { class: "row-title-group" }, [
          el("strong", { class: "printer-name", title: c.display_name, text: c.display_name }),
          el("span", { class: "badge " + tierCls, text: c.tier_label || ("Tier " + (c.tier || 1)) }),
        ]),
        c.already_paired
          ? el("span", { class: "badge badge-ready", text: "Already Paired" })
          : el("button", { type: "button", class: "btn btn-sm btn-primary", text: "Pair Printer", onclick: (e) => pairCandidate(c, e.currentTarget) }),
      ]);

      const meta = el("div", { class: "row-meta" }, [
        epText ? el("span", { class: "mono", text: epText }) : null,
        c.identity && c.identity.uuid ? el("span", { class: "mono", text: "UUID " + c.identity.uuid }) : null,
        c.protocols && c.protocols.length ? el("span", { text: "Protocols: " + c.protocols.join(", ") }) : null,
      ]);

      const spkiBox = c.spki_fingerprint
        ? el("div", { class: "spki-box" }, [
            el("span", { class: "spki-label", text: "IPPS TOFU Certificate Fingerprint (SPKI SHA-256)" }),
            el("code", { class: "mono spki-value", text: c.spki_fingerprint }),
          ])
        : null;

      const warnBox = c.tier_warning
        ? el("div", { class: "inline-banner banner-warning", text: c.tier_warning })
        : null;

      list.appendChild(el("article", { class: "candidate-row" }, [header, meta, spkiBox, warnBox]));
    }
    results.appendChild(list);
  }

  async function pairCandidate(candidate, btn) {
    const createQueue = document.getElementById("pair-create-queue").checked;
    const errBox = document.getElementById("discover-error");
    errBox.classList.add("hidden");
    btn.disabled = true;
    btn.setAttribute("aria-busy", "true");
    try {
      await apiFetch("/api/printers/pair", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          candidate_id: candidate.id,
          slug: candidate.id,
          display_name: candidate.display_name,
          identity: candidate.identity,
          endpoints: candidate.endpoints,
          capabilities: candidate.capabilities,
          accept_spki: candidate.spki_fingerprint || "",
          create_os_queue: createQueue,
        }),
      });
      closeModal("modal-add-printer");
      await loadPrinters();
      switchView("printers");
    } catch (err) {
      errBox.textContent = formatErrorText(err);
      errBox.classList.remove("hidden");
      btn.disabled = false;
      btn.removeAttribute("aria-busy");
    }
  }

  // --- Quirks Modal ---
  function openQuirksModal(printer, triggerEl) {
    state.quirksPrinterId = printer.id;
    document.getElementById("quirks-printer-label").textContent = "Firmware calibration profile for " + printer.display_name + " (" + printer.id + ")";
    document.getElementById("quirks-error").classList.add("hidden");
    const q = printer.quirks || {};
    document.getElementById("q-disable-expect").checked = Boolean(q.disable_expect_100_continue);
    document.getElementById("q-force-buffered").checked = Boolean(q.force_buffered_content_length);
    document.getElementById("q-force-close").checked = Boolean(q.force_connection_close);
    document.getElementById("q-force-ipp11").checked = Boolean(q.force_ipp11);
    document.getElementById("q-disable-create-job").checked = Boolean(q.disable_create_job);
    document.getElementById("q-sheet-back").value = q.sheet_back_override || "";
    document.getElementById("q-preferred-format").value = q.preferred_format || "";
    document.getElementById("q-wake-delay").value = String(q.wake_retry_delay_ms || 0);
    openModal("modal-quirks", triggerEl);
  }

  async function saveQuirks(e) {
    e.preventDefault();
    if (!state.quirksPrinterId) return;
    const btn = document.getElementById("btn-save-quirks");
    const errBox = document.getElementById("quirks-error");
    errBox.classList.add("hidden");
    btn.disabled = true;
    btn.setAttribute("aria-busy", "true");
    try {
      await apiFetch("/api/printers/" + encodeURIComponent(state.quirksPrinterId) + "/quirks", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          disable_expect_100_continue: document.getElementById("q-disable-expect").checked,
          force_buffered_content_length: document.getElementById("q-force-buffered").checked,
          force_connection_close: document.getElementById("q-force-close").checked,
          force_ipp11: document.getElementById("q-force-ipp11").checked,
          disable_create_job: document.getElementById("q-disable-create-job").checked,
          sheet_back_override: document.getElementById("q-sheet-back").value,
          preferred_format: document.getElementById("q-preferred-format").value,
          wake_retry_delay_ms: parseInt(document.getElementById("q-wake-delay").value, 10) || 0,
        }),
      });
      closeModal("modal-quirks");
      await loadPrinters();
    } catch (err) {
      errBox.textContent = formatErrorText(err);
      errBox.classList.remove("hidden");
    } finally {
      btn.disabled = false;
      btn.removeAttribute("aria-busy");
    }
  }

  // --- Retrust Modal ---
  function openRetrustModal(printer, triggerEl) {
    state.retrustPrinterId = printer.id;
    const oldSPKI = (printer.health && printer.health.old_spki) || printer.pinned_spki || "";
    const newSPKI = (printer.health && printer.health.new_spki) || printer.pending_spki || "";
    document.getElementById("retrust-printer-name").textContent = printer.display_name;
    document.getElementById("retrust-old-spki").textContent = oldSPKI || "(none)";
    document.getElementById("retrust-new-spki").textContent = newSPKI || "(unavailable)";
    document.getElementById("retrust-confirm-check").checked = false;
    document.getElementById("retrust-error").classList.add("hidden");
    openModal("modal-retrust", triggerEl);
  }

  async function submitRetrust(e) {
    e.preventDefault();
    if (!state.retrustPrinterId) return;
    const confirmBox = document.getElementById("retrust-confirm-check");
    const errBox = document.getElementById("retrust-error");
    errBox.classList.add("hidden");
    if (!confirmBox.checked) {
      errBox.textContent = "Please check the confirmation box before trusting the new certificate.";
      errBox.classList.remove("hidden");
      confirmBox.focus();
      return;
    }
    const oldSPKI = document.getElementById("retrust-old-spki").textContent;
    const newSPKI = document.getElementById("retrust-new-spki").textContent;
    const btn = document.getElementById("btn-confirm-retrust");
    btn.disabled = true;
    btn.setAttribute("aria-busy", "true");
    try {
      await apiFetch("/api/printers/" + encodeURIComponent(state.retrustPrinterId) + "/retrust", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          expected_old_spki: oldSPKI === "(none)" ? "" : oldSPKI,
          new_spki: newSPKI,
          confirm: true,
        }),
      });
      closeModal("modal-retrust");
      await Promise.all([loadPrinters(), loadJobs()]);
    } catch (err) {
      errBox.textContent = formatErrorText(err);
      errBox.classList.remove("hidden");
    } finally {
      btn.disabled = false;
      btn.removeAttribute("aria-busy");
    }
  }

  // --- Direct Print & Live Canvas Preview ---
  function syncDirectPrintPrinterSelect() {
    const sel = document.getElementById("dp-printer");
    const prev = sel.value;
    clearNode(sel);
    if (state.printers.length === 0) {
      sel.appendChild(el("option", { value: "", text: "No paired printers — add a printer first" }));
      return;
    }
    for (const p of state.printers) {
      sel.appendChild(el("option", { value: p.id, text: p.display_name + " (" + ((p.health && p.health.state) || "ready") + ")" }));
    }
    if (prev && state.printers.some((p) => p.id === prev)) sel.value = prev;
    updatePDFNotice();
  }

  function handleFileSelected(file) {
    const errBox = document.getElementById("direct-print-error");
    errBox.classList.add("hidden");
    state.selectedFile = null;
    state.previewImage = null;
    state.previewText = "";

    const lbl = document.getElementById("dp-dropzone-label");
    const meta = document.getElementById("dp-file-meta");

    if (!file) {
      lbl.textContent = "Drop a PNG, JPEG, PWG, TXT, or PDF file here, or choose a file";
      meta.textContent = "";
      updatePDFNotice();
      renderPreviewCanvas();
      return;
    }

    if (file.size > MAX_UPLOAD_BYTES) {
      errBox.textContent = "This file is " + (file.size / (1024 * 1024)).toFixed(1) + " MB, which exceeds the 256 MB safety limit. Split the document or reduce resolution.";
      errBox.classList.remove("hidden");
      lbl.textContent = "File too large (exceeds 256 MB limit)";
      meta.textContent = "";
      return;
    }

    state.selectedFile = file;
    lbl.textContent = file.name;
    meta.textContent = (file.size / 1024).toFixed(1) + " KB · " + (file.type || "auto-detected");
    updatePDFNotice();

    if (file.type === "image/png" || file.type === "image/jpeg" || /\.(png|jpe?g)$/i.test(file.name)) {
      const reader = new FileReader();
      reader.onload = () => {
        const img = new Image();
        img.onload = () => {
          state.previewImage = img;
          renderPreviewCanvas();
        };
        img.src = String(reader.result);
      };
      reader.readAsDataURL(file);
    } else if (file.type === "text/plain" || /\.txt$/i.test(file.name)) {
      const reader = new FileReader();
      reader.onload = () => {
        state.previewText = String(reader.result || "").slice(0, 600);
        renderPreviewCanvas();
      };
      reader.readAsText(file.slice(0, 2048));
    } else {
      renderPreviewCanvas();
    }
  }

  function updatePDFNotice() {
    const box = document.getElementById("direct-print-pdf-notice");
    const file = state.selectedFile;
    const isPDF = file && (file.type === "application/pdf" || /\.pdf$/i.test(file.name));
    if (!isPDF) {
      box.classList.add("hidden");
      return;
    }
    const printerId = document.getElementById("dp-printer").value;
    const printer = state.printers.find((p) => p.id === printerId);
    const nativePDF = printer && printer.capabilities && printer.capabilities.native_pdf;
    const pdfRaster = state.daemon && state.daemon.pdf_raster_enabled;
    if (!nativePDF && !pdfRaster) {
      box.textContent = "This printer is raster-only and direct PDF rasterization is disabled in the lean build. Print this PDF from your PDF viewer using the OpenPrinterDriver OS queue (Ctrl+P / Cmd+P), or rebuild with -tags pdfium.";
      box.classList.remove("hidden");
    } else {
      box.classList.add("hidden");
    }
  }

  function renderPreviewCanvas() {
    const canvas = document.getElementById("dp-preview-canvas");
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const media = document.getElementById("dp-media").value || "Letter";
    const orientation = document.getElementById("dp-orientation").value || "auto";
    const nup = parseInt(document.getElementById("dp-nup").value, 10) || 1;
    const nupBorder = document.getElementById("dp-nup-border").checked;
    const nupOrder = document.getElementById("dp-nup-order").value || "lrtb";
    const colorMode = document.getElementById("dp-color-mode").value || "color";
    const pageRanges = document.getElementById("dp-pages").value.trim();

    const ratios = { Letter: 8.5 / 11, A4: 210 / 297, Legal: 8.5 / 14, A5: 148 / 210, "4x6": 4 / 6 };
    let ratio = ratios[media] || (8.5 / 11);
    const isLandscape = orientation === "landscape" || (orientation === "auto" && (nup === 2 || nup === 6));
    if (isLandscape) ratio = 1 / ratio;

    const baseW = 340;
    const baseH = Math.round(baseW / ratio);
    canvas.width = baseW;
    canvas.height = Math.min(460, Math.max(220, baseH));

    // White sheet background
    ctx.fillStyle = "#FFFFFF";
    ctx.fillRect(0, 0, canvas.width, canvas.height);

    // Printable margin guide
    const pad = 16;
    const innerW = canvas.width - pad * 2;
    const innerH = canvas.height - pad * 2;

    const gridMap = {
      1: [1, 1],
      2: isLandscape ? [2, 1] : [1, 2],
      4: [2, 2],
      6: isLandscape ? [3, 2] : [2, 3],
      9: [3, 3],
      16: [4, 4],
    };
    const [cols, rows] = gridMap[nup] || [1, 1];
    const gutter = nup > 1 ? 8 : 0;
    const cellW = (innerW - gutter * (cols - 1)) / cols;
    const cellH = (innerH - gutter * (rows - 1)) / rows;

    const coords = [];
    if (nupOrder === "lrtb") {
      for (let r = 0; r < rows; r++) for (let c = 0; c < cols; c++) coords.push([c, r]);
    } else if (nupOrder === "rltb") {
      for (let r = 0; r < rows; r++) for (let c = cols - 1; c >= 0; c--) coords.push([c, r]);
    } else if (nupOrder === "tblr") {
      for (let c = 0; c < cols; c++) for (let r = 0; r < rows; r++) coords.push([c, r]);
    } else {
      for (let c = cols - 1; c >= 0; c--) for (let r = 0; r < rows; r++) coords.push([c, r]);
    }

    coords.forEach(([c, r], idx) => {
      const x = pad + c * (cellW + gutter);
      const y = pad + r * (cellH + gutter);

      if (state.previewImage && idx === 0) {
        drawScaledPreviewImage(ctx, state.previewImage, x, y, cellW, cellH);
      } else {
        ctx.fillStyle = "#F3F4F6";
        ctx.fillRect(x, y, cellW, cellH);
        if (state.previewText && idx === 0) {
          ctx.fillStyle = "#111827";
          ctx.font = "10px monospace";
          const lines = state.previewText.split(/\r?\n/).slice(0, Math.max(3, Math.floor(cellH / 14)));
          lines.forEach((line, li) => ctx.fillText(line.slice(0, 38), x + 6, y + 14 + li * 13));
        } else {
          // Placeholder layout lines
          ctx.fillStyle = "#D1D5DB";
          const lineCount = Math.max(2, Math.min(6, Math.floor(cellH / 26)));
          for (let li = 0; li < lineCount; li++) {
            const lw = li === lineCount - 1 ? cellW * 0.55 : cellW * 0.78;
            ctx.fillRect(x + cellW * 0.1, y + cellH * 0.22 + li * 14, lw, 5);
          }
          ctx.fillStyle = "#4B5563";
          ctx.font = "600 11px sans-serif";
          ctx.fillText("P" + (idx + 1), x + 6, y + 14);
        }
      }

      if (nupBorder || nup > 1) {
        ctx.strokeStyle = nupBorder ? "#888888" : "#CBD5E1";
        ctx.lineWidth = nupBorder ? 1.2 : 0.75;
        ctx.strokeRect(x + 0.5, y + 0.5, cellW - 1, cellH - 1);
      }
    });

    // Apply live Grayscale / B&W simulation pixel pass
    if (colorMode === "grayscale" || colorMode === "bw-text" || colorMode === "bw-photo") {
      try {
        const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
        const d = imgData.data;
        const biLevel = colorMode === "bw-text" || colorMode === "bw-photo";
        for (let i = 0; i < d.length; i += 4) {
          const lum = Math.round(0.2126 * d[i] + 0.7152 * d[i + 1] + 0.0722 * d[i + 2]);
          const out = biLevel ? (lum < 140 ? 18 : 255) : lum;
          d[i] = out;
          d[i + 1] = out;
          d[i + 2] = out;
        }
        ctx.putImageData(imgData, 0, 0);
      } catch (_) {}
    }

    const summary = document.getElementById("preview-summary");
    summary.textContent = media + " · " + nup + "-up · " + colorMode + (pageRanges ? " · Pages " + pageRanges : "");
  }

  function drawScaledPreviewImage(ctx, img, x, y, w, h) {
    const scaleMode = document.getElementById("dp-scale").value || "fit";
    const iw = img.naturalWidth || img.width;
    const ih = img.naturalHeight || img.height;
    if (!iw || !ih) return;
    let scale = Math.min(w / iw, h / ih);
    if (scaleMode === "fill") scale = Math.max(w / iw, h / ih);
    const dw = iw * scale;
    const dh = ih * scale;
    const dx = x + (w - dw) / 2;
    const dy = y + (h - dh) / 2;
    ctx.save();
    ctx.beginPath();
    ctx.rect(x, y, w, h);
    ctx.clip();
    ctx.drawImage(img, dx, dy, dw, dh);
    ctx.restore();
  }

  async function submitDirectPrint(e) {
    e.preventDefault();
    const errBox = document.getElementById("direct-print-error");
    errBox.classList.add("hidden");

    const printerId = document.getElementById("dp-printer").value;
    if (!printerId) {
      errBox.textContent = "Pair and select a printer before submitting a Direct Print job.";
      errBox.classList.remove("hidden");
      return;
    }
    if (!state.selectedFile) {
      errBox.textContent = "Choose a PNG, JPEG, PWG, TXT, or PDF file to print.";
      errBox.classList.remove("hidden");
      return;
    }

    const btn = document.getElementById("btn-submit-print");
    btn.disabled = true;
    btn.setAttribute("aria-busy", "true");
    btn.textContent = "Sending...";

    try {
      // Append ALL metadata fields BEFORE 'file' so the server streams directly into
      // the encrypted spool with zero memory buffering and zero plaintext disk writes.
      const fd = new FormData();
      fd.append("printer_id", printerId);
      fd.append("document_name", state.selectedFile.name);
      fd.append("color_mode", document.getElementById("dp-color-mode").value);
      fd.append("dither_mode", document.getElementById("dp-dither-mode").value);
      fd.append("duplex", document.getElementById("dp-duplex").value);
      fd.append("nup", document.getElementById("dp-nup").value);
      fd.append("nup_border", document.getElementById("dp-nup-border").checked ? "true" : "false");
      fd.append("nup_order", document.getElementById("dp-nup-order").value);
      fd.append("scale_mode", document.getElementById("dp-scale").value);
      fd.append("orientation", document.getElementById("dp-orientation").value);
      fd.append("page_ranges", document.getElementById("dp-pages").value.trim());
      fd.append("copies", document.getElementById("dp-copies").value || "1");
      fd.append("collate", document.getElementById("dp-collate").checked ? "true" : "false");
      fd.append("media", document.getElementById("dp-media").value);
      fd.append("quality", document.getElementById("dp-quality").value);
      fd.append("file", state.selectedFile, state.selectedFile.name);

      await apiFetch("/api/jobs", { method: "POST", body: fd });
      showToast("success", "Print job queued", state.selectedFile.name + " sent to encrypted local spool.", { label: "View Jobs", onClick: () => switchView("jobs") });
      await loadJobs();
    } catch (err) {
      errBox.textContent = formatErrorText(err);
      errBox.classList.remove("hidden");
    } finally {
      btn.disabled = false;
      btn.removeAttribute("aria-busy");
      btn.textContent = "Print Document";
    }
  }

  // --- Jobs & Manual Duplex ---
  function renderManualDuplexDiagram(flipEdge) {
    const isShort = flipEdge === "short";
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("viewBox", "0 0 120 90");
    svg.setAttribute("class", "duplex-diagram");
    svg.setAttribute("aria-hidden", "true");

    const rect = document.createElementNS(SVG_NS, "rect");
    rect.setAttribute("x", "32");
    rect.setAttribute("y", "12");
    rect.setAttribute("width", "56");
    rect.setAttribute("height", "66");
    rect.setAttribute("rx", "4");
    rect.setAttribute("fill", "none");
    rect.setAttribute("stroke", "currentColor");
    rect.setAttribute("stroke-width", "2.2");
    svg.appendChild(rect);

    const axis = document.createElementNS(SVG_NS, "line");
    if (isShort) {
      axis.setAttribute("x1", "16");
      axis.setAttribute("y1", "45");
      axis.setAttribute("x2", "104");
      axis.setAttribute("y2", "45");
    } else {
      axis.setAttribute("x1", "60");
      axis.setAttribute("y1", "4");
      axis.setAttribute("x2", "60");
      axis.setAttribute("y2", "86");
    }
    axis.setAttribute("stroke", "currentColor");
    axis.setAttribute("stroke-width", "1.6");
    axis.setAttribute("stroke-dasharray", "4 3");
    svg.appendChild(axis);

    const arrow = document.createElementNS(SVG_NS, "path");
    arrow.setAttribute("d", isShort ? "M96 24 C108 36, 108 54, 96 66 M92 60 L96 66 L102 62" : "M38 78 C50 88, 70 88, 82 78 M76 75 L82 78 L79 84");
    arrow.setAttribute("fill", "none");
    arrow.setAttribute("stroke", "currentColor");
    arrow.setAttribute("stroke-width", "2.2");
    arrow.setAttribute("stroke-linecap", "round");
    arrow.setAttribute("stroke-linejoin", "round");
    svg.appendChild(arrow);

    return svg;
  }

  function renderJobs() {
    const activeCount = state.jobs.filter((j) => j.state !== "completed" && j.state !== "canceled").length;
    document.getElementById("nav-jobs-count").textContent = String(activeCount);

    const errBox = document.getElementById("jobs-error");
    const container = document.getElementById("jobs-container");
    clearNode(container);

    if (state.jobsError) {
      errBox.textContent = formatErrorText(state.jobsError);
      errBox.classList.remove("hidden");
    } else {
      errBox.classList.add("hidden");
    }

    if (!state.jobsLoaded) {
      container.appendChild(el("div", { class: "skeleton-row" }, [el("div", { class: "skeleton-bar w-40" }), el("div", { class: "skeleton-bar w-70" })]));
      return;
    }

    if (state.jobs.length === 0) {
      container.appendChild(el("div", { class: "empty-state" }, [
        el("h2", { text: "No active jobs" }),
        el("p", { text: "Your print history and spooled document bytes are cryptographically erased on completion or cancellation." }),
      ]));
      return;
    }

    const list = el("div", { class: "stack-list" });
    for (const j of state.jobs) {
      const pct = Math.max(0, Math.min(100, Number(j.progress_pct) || 0));
      const stateClassMap = {
        completed: "badge-ready",
        printing: "badge-relocating",
        sending: "badge-relocating",
        rendering: "badge-sleeping",
        queued: "badge-sleeping",
        waiting_manual_duplex: "badge-sleeping",
        paused_attention: "badge-attention",
        paused_cert_mismatch: "badge-blocked",
        uncertain_needs_confirm: "badge-attention",
        failed: "badge-blocked",
        canceled: "badge-neutral",
      };
      const badge = el("span", { class: "badge " + (stateClassMap[j.state] || "badge-neutral"), text: j.state.replace(/_/g, " ") });

      const top = el("div", { class: "row-top" }, [
        el("div", { class: "row-title-group" }, [
          el("strong", { class: "printer-name", title: j.document_name, text: j.document_name }),
          badge,
        ]),
        el("span", { class: "mono muted-text", text: (j.pages_done || 0) + " / " + (j.pages_total || 1) + " pages" }),
      ]);

      const meta = el("div", { class: "row-meta" }, [
        el("span", { text: "Printer: " + (j.printer_name || j.printer_id) }),
        j.media ? el("span", { text: j.media }) : null,
        j.duplex ? el("span", { text: j.duplex }) : null,
        j.state_message ? el("span", { text: j.state_message }) : null,
      ]);

      const progress = el("progress", { class: "job-progress", value: String(pct), max: "100", "aria-label": "Job progress " + pct + "%" });

      let specialCard = null;
      if (j.state === "waiting_manual_duplex" && j.manual_duplex) {
        const md = j.manual_duplex;
        const edgeName = md.flip_edge === "short" ? "Short Edge (flip upward like a notepad)" : "Long Edge (flip sideways like turning a book page)";
        const steps = el("ol", { class: "duplex-steps" }, [
          el("li", { text: "Take the printed stack (" + (md.pass1_sheets || 1) + " sheet(s)) from the output tray without reordering." }),
          md.odd_page_count ? el("li", { text: "Odd page count detected: set the last single-sided sheet aside before reloading." }) : null,
          el("li", { text: "Flip the stack along the " + edgeName + " and place it back into the input tray." }),
        ]);
        specialCard = el("div", { class: "manual-duplex-card" }, [
          renderManualDuplexDiagram(md.flip_edge),
          el("div", null, [
            el("strong", { text: "Manual Duplex — Pass 1 Complete" }),
            steps,
            el("button", { type: "button", class: "btn btn-sm btn-primary", text: "Continue Pass 2", onclick: (e) => jobAction(j.id, "resume-duplex", e.currentTarget) }),
          ]),
        ]);
      } else if (j.state === "paused_cert_mismatch" && j.cert_mismatch) {
        const printer = state.printers.find((p) => p.id === j.printer_id) || {
          id: j.printer_id,
          display_name: j.printer_name || j.printer_id,
          pinned_spki: j.cert_mismatch.old_spki,
          pending_spki: j.cert_mismatch.new_spki,
        };
        specialCard = el("div", { class: "inline-banner banner-error", role: "alert" }, [
          el("span", { text: "TLS certificate mismatch paused this job. Verify the new SPKI fingerprint before resuming." }),
          el("button", { type: "button", class: "btn btn-sm btn-danger", text: "Verify Certificate", onclick: (e) => openRetrustModal(printer, e.currentTarget) }),
        ]);
      } else if (j.state === "uncertain_needs_confirm") {
        specialCard = el("div", { class: "inline-banner banner-warning", role: "alert" }, [
          el("span", { text: "Connection dropped after sending pages. Check the printer tray first so you do not print duplicates." }),
          el("button", { type: "button", class: "btn btn-sm btn-primary", text: "Confirm & Retry", onclick: (e) => jobAction(j.id, "confirm-retry", e.currentTarget) }),
        ]);
      } else if (j.error) {
        specialCard = el("div", { class: "inline-banner banner-error", role: "alert", text: formatErrorText(j.error) });
      }

      const terminal = j.state === "completed" || j.state === "canceled";
      const actions = el("div", { class: "row-actions" }, [
        !terminal ? el("button", { type: "button", class: "btn btn-sm btn-danger-outline", text: "Cancel Job", onclick: (e) => jobAction(j.id, "cancel", e.currentTarget) }) : null,
        j.state === "failed" ? el("button", { type: "button", class: "btn btn-sm btn-secondary", text: "Retry Job", onclick: (e) => jobAction(j.id, "retry", e.currentTarget) }) : null,
      ]);

      list.appendChild(el("article", { class: "job-row" }, [top, meta, progress, specialCard, actions.childNodes.length ? actions : null]));
    }
    container.appendChild(list);
  }

  async function jobAction(jobId, action, btn) {
    btn.disabled = true;
    btn.setAttribute("aria-busy", "true");
    try {
      await apiFetch("/api/jobs/" + encodeURIComponent(jobId) + "/" + action, { method: "POST" });
      await loadJobs();
    } catch (err) {
      showToast("error", "Job action failed", formatErrorText(err));
      btn.disabled = false;
      btn.removeAttribute("aria-busy");
    }
  }

  // --- OS Diagnostics ---
  function renderDiagnosticsLoading() {
    const container = document.getElementById("diagnostics-container");
    clearNode(container);
    container.appendChild(el("div", { class: "skeleton-row" }, [
      el("span", { class: "muted-text", text: "Inspecting OS queues..." }),
      el("div", { class: "skeleton-bar w-70" }),
    ]));
  }

  function renderDiagnostics() {
    const errBox = document.getElementById("diagnostics-error");
    const container = document.getElementById("diagnostics-container");
    clearNode(container);

    if (state.diagnosticsError) {
      errBox.textContent = formatErrorText(state.diagnosticsError);
      errBox.classList.remove("hidden");
      return;
    }
    errBox.classList.add("hidden");

    const report = state.diagnostics && state.diagnostics.report;
    if (!report) {
      container.appendChild(el("div", { class: "empty-state" }, [el("h2", { text: "No diagnostics data yet" })]));
      return;
    }

    const plat = report.platform || {};
    container.appendChild(el("div", { class: "panel diag-summary" }, [
      el("span", null, [el("strong", { text: "Platform: " }), el("span", { class: "mono", text: (plat.os || "unknown") + "/" + (plat.arch || "") })]),
      plat.os === "windows" ? el("span", null, [el("strong", { text: "Windows RequireIPPS: " }), el("span", { text: plat.require_ipps ? "Enabled" : "Off" })]) : null,
      plat.os === "windows" ? el("span", null, [el("strong", { text: "Protected Print (WPP): " }), el("span", { text: plat.wpp_active ? "Active" : "Inactive" })]) : null,
      plat.os !== "windows" ? el("span", null, [el("strong", { text: "CUPS: " }), el("span", { text: plat.cups_running ? "Running" : "Not detected" })]) : null,
    ]));

    for (const w of report.warnings || []) {
      container.appendChild(el("div", { class: "inline-banner banner-warning", text: w }));
    }

    container.appendChild(el("div", { class: "inline-banner banner-info", text: "Non-destructive guarantee: OpenPrinterDriver never alters or deletes your pre-existing vendor print queues. You can safely add a side-by-side OpenPrinterDriver queue below." }));

    const queues = Array.isArray(report.queues) ? report.queues : [];
    if (queues.length === 0) {
      container.appendChild(el("div", { class: "empty-state" }, [
        el("h2", { text: "All OS print queues look healthy" }),
        el("p", { text: "No brittle WSD or legacy print queues were found on this machine." }),
      ]));
    } else {
      const tbody = el("tbody");
      for (const q of queues) {
        const isV4 = /v4|class driver|wsd/i.test(q.driver || "") && !q.is_owned;
        const badge = q.is_owned
          ? el("span", { class: "badge badge-ready", text: "OPD Managed" })
          : q.is_wsd
            ? el("span", { class: "badge badge-blocked", text: "Brittle WSD Port" })
            : isV4
              ? el("span", { class: "badge badge-attention", text: "Legacy / V4" })
              : el("span", { class: "badge badge-neutral", text: "Untouched System Queue" });
        tbody.appendChild(el("tr", null, [
          el("td", { text: q.name }),
          el("td", { class: "mono", text: q.port || "-" }),
          el("td", { text: q.driver || "-" }),
          el("td", null, [badge]),
          el("td", { text: q.recommendation || (q.is_owned ? "Healthy loopback IPP queue." : "Untouched.") }),
        ]));
      }
      const table = el("table", { class: "data-table" }, [
        el("thead", null, [
          el("tr", null, [
            el("th", { text: "OS Queue" }),
            el("th", { text: "Port / URI" }),
            el("th", { text: "Driver" }),
            el("th", { text: "Health" }),
            el("th", { text: "Guidance" }),
          ]),
        ]),
        tbody,
      ]);
      container.appendChild(el("div", { class: "table-wrap" }, [table]));
    }

    const unqueued = (state.printers || []).filter((p) => !p.os_queue_active);
    if (unqueued.length > 0) {
      const box = el("div", { class: "panel stack-list" }, [
        el("h2", { text: "Create Safe Side-by-Side OpenPrinterDriver Queue" }),
      ]);
      for (const p of unqueued) {
        box.appendChild(el("div", { class: "row-top" }, [
          el("span", { text: p.display_name }),
          el("button", { type: "button", class: "btn btn-sm btn-primary", text: "Create Safe Side-by-Side Queue", onclick: (e) => installQueue(p, e.currentTarget) }),
        ]));
      }
      container.appendChild(box);
    }
  }

  // --- SSE live stream with exponential backoff & full state resync ---
  function connectSSE() {
    if (state.sse) {
      try { state.sse.close(); } catch (_) {}
      state.sse = null;
    }
    if (state.sseTimer) {
      window.clearTimeout(state.sseTimer);
      state.sseTimer = null;
    }

    const banner = document.getElementById("sse-banner");
    const es = new EventSource("/api/events");
    state.sse = es;

    es.addEventListener("ready", () => {
      const wasDisconnected = !banner.classList.contains("hidden");
      banner.classList.add("hidden");
      state.sseBackoffMs = 1000;
      if (wasDisconnected) {
        loadAll();
      }
    });

    es.addEventListener("printer", () => {
      loadPrinters();
    });

    es.addEventListener("health", (ev) => {
      try {
        const parsed = JSON.parse(ev.data);
        const payload = parsed && parsed.data;
        if (payload && payload.health && payload.health.ip_auto_healed) {
          showToast("info", "Printer IP updated automatically", "Relocated to " + (payload.health.current_host || "new LAN address") + ".");
        }
      } catch (_) {}
      loadPrinters();
    });

    es.addEventListener("job", () => {
      loadJobs();
    });

    es.addEventListener("toast", (ev) => {
      try {
        const parsed = JSON.parse(ev.data);
        const t = parsed && parsed.data;
        if (t && t.title) showToast(t.level || "info", t.title, t.message || "");
      } catch (_) {}
    });

    es.onerror = () => {
      try { es.close(); } catch (_) {}
      state.sse = null;
      banner.classList.remove("hidden");
      const delay = state.sseBackoffMs;
      state.sseBackoffMs = Math.min(15000, state.sseBackoffMs * 2);
      state.sseTimer = window.setTimeout(connectSSE, delay);
    };
  }

  // --- Boot & Event Wiring ---
  function bindEvents() {
    document.getElementById("btn-theme-toggle").addEventListener("click", toggleTheme);
    document.getElementById("btn-open-add-printer").addEventListener("click", (e) => {
      openModal("modal-add-printer", e.currentTarget);
      if (!state.discoverScanned) runDiscover();
    });
    document.getElementById("btn-refresh-printers").addEventListener("click", loadPrinters);
    document.getElementById("btn-refresh-jobs").addEventListener("click", loadJobs);
    document.getElementById("btn-refresh-diagnostics").addEventListener("click", loadDiagnostics);
    document.getElementById("btn-run-discover").addEventListener("click", runDiscover);
    document.getElementById("probe-form").addEventListener("submit", runProbe);
    document.getElementById("quirks-form").addEventListener("submit", saveQuirks);
    document.getElementById("retrust-form").addEventListener("submit", submitRetrust);
    document.getElementById("btn-sse-retry").addEventListener("click", () => {
      state.sseBackoffMs = 1000;
      connectSSE();
    });

    for (const btn of document.querySelectorAll(".nav-item")) {
      btn.addEventListener("click", () => switchView(btn.getAttribute("data-view")));
    }

    for (const btn of document.querySelectorAll("[data-close-modal]")) {
      btn.addEventListener("click", () => closeModal(btn.getAttribute("data-close-modal")));
    }

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && state.activeModal) {
        closeModal(state.activeModal);
      }
    });

    // Direct print dropzone & live preview
    const dropzone = document.getElementById("dp-dropzone");
    const fileInput = document.getElementById("dp-file-input");
    dropzone.addEventListener("click", () => fileInput.click());
    dropzone.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        fileInput.click();
      }
    });
    dropzone.addEventListener("dragover", (e) => {
      e.preventDefault();
      dropzone.classList.add("drag-over");
    });
    dropzone.addEventListener("dragleave", () => dropzone.classList.remove("drag-over"));
    dropzone.addEventListener("drop", (e) => {
      e.preventDefault();
      dropzone.classList.remove("drag-over");
      if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) {
        handleFileSelected(e.dataTransfer.files[0]);
      }
    });
    fileInput.addEventListener("change", () => {
      if (fileInput.files && fileInput.files[0]) handleFileSelected(fileInput.files[0]);
    });

    const dpForm = document.getElementById("direct-print-form");
    dpForm.addEventListener("submit", submitDirectPrint);
    dpForm.addEventListener("change", () => {
      updatePDFNotice();
      renderPreviewCanvas();
    });
    document.getElementById("dp-pages").addEventListener("input", renderPreviewCanvas);
    document.getElementById("btn-reset-print").addEventListener("click", () => {
      dpForm.reset();
      handleFileSelected(null);
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    initTheme();
    bindEvents();
    renderPrinters();
    renderJobs();
    renderPreviewCanvas();
    loadAll();
    connectSSE();
  });
})();
