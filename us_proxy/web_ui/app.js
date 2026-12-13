(() => {
  const PROVIDER_LABELS = {
    vpngate: "VPNGate",
    "vpngate-mirror": "VPNGate Mirror",
    riseup: "RiseupVPN",
    coopvpn: "CoopVPN",
  };
  const POLL_IDLE_MS = 2500;
  const POLL_BUSY_MS = 1000;
  const TRANSITION_TIMEOUT_MS = 120000;

  // static/i18n.js loads first; fall back to raw keys if it failed to load.
  const I18N = window.FreeVPNI18n || { t: (k) => k, apply() {}, lang: () => "en", languages: [] };
  const t = (key, vars) => I18N.t(key, vars);

  function readStore(key, fallback) {
    try {
      const v = localStorage.getItem(key);
      return v === null ? fallback : v;
    } catch (_) {
      return fallback;
    }
  }
  function writeStore(key, value) {
    try {
      if (value === null || value === undefined || value === "") localStorage.removeItem(key);
      else localStorage.setItem(key, value);
    } catch (_) {}
  }
  function readJson(key, fallback) {
    try {
      const v = JSON.parse(readStore(key, ""));
      return Array.isArray(fallback) ? (Array.isArray(v) ? v : fallback) : (v || fallback);
    } catch (_) {
      return fallback;
    }
  }

  const state = {
    status: {},
    providers: [],
    countries: [],
    serversByCountry: {},
    providerDetails: {},
    probingCountry: null,
    pinging: false,
    selectedCountry: readStore("freevpn_country", "US"),
    selectedProvider: "all",
    expandedCountry: null,
    search: "",
    action: null,
    favorites: new Set(readJson("freevpn_favs", [])),
    // [{country, provider, label}] from /api/favorites, or built from the
    // local set when the gateway has no favorites endpoint.
    favoriteItems: [],
    favoritesRemote: false,
    lastAnnounced: "",
    token: readStore("freevpn_token", ""),
    quickStartDismissed: readStore("freevpn_qs_dismissed", "") === "1",
    tunnelOrigin: readStore("freevpn_tunnel_origin", ""),
    lastBytesIn: null,
    lastBytesOut: null,
    lastSampleAt: null,
    samples: [],
    wgConfigText: "",
    wgEndpoint: "",
    tunnel: null,
    pollTimer: null,
  };

  const $ = (id) => document.getElementById(id);

  function escapeHtml(value) {
    return String(value === null || value === undefined ? "" : value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function providerLabel(id) {
    if (!id || id === "all") return "Auto";
    const found = state.providers.find((p) => p.id === id);
    return (found && found.name) || PROVIDER_LABELS[id] || id;
  }

  // Auto routing is on unless the gateway reports a pinned provider.
  function isAutoMode(st) {
    return st.auto_provider !== false && !st.requested_provider;
  }

  function pingClass(ms) {
    const val = Number(ms) || 0;
    if (!val) return "";
    if (val <= 60) return "ping-good";
    if (val <= 140) return "ping-ok";
    return "ping-bad";
  }

  function fmtPing(ms) {
    const val = Number(ms) || 0;
    return val > 0 ? `${Math.round(val)}ms` : "";
  }

  function countryProviderDetails(c) {
    const fresh = state.providerDetails[c.code];
    if (fresh && fresh.length) return fresh;
    if (c.provider_details && c.provider_details.length) return c.provider_details;
    return (c.providers || []).map((p) => ({ id: p, name: providerLabel(p), servers: null, best_ping_ms: null }));
  }

  function flagOf(code) {
    const cc = (code || "").toUpperCase();
    if (!/^[A-Z]{2}$/.test(cc)) return "🌐";
    return String.fromCodePoint(...[...cc].map((c) => 0x1f1e6 + c.charCodeAt(0) - 65));
  }

  function fmtBytes(n) {
    const val = Math.max(0, Number(n) || 0);
    if (val >= 1e9) return (val / 1e9).toFixed(2) + " GB";
    if (val >= 1e6) return (val / 1e6).toFixed(1) + " MB";
    if (val >= 1e3) return (val / 1e3).toFixed(0) + " KB";
    return Math.round(val) + " B";
  }

  function fmtRate(bps) {
    const val = Math.max(0, Number(bps) || 0);
    if (val >= 1e6) return (val / 1e6).toFixed(1) + " MB/s";
    if (val >= 1e3) return (val / 1e3).toFixed(0) + " KB/s";
    return Math.round(val) + " B/s";
  }

  // Download links cannot send headers, so they carry the token in the query.
  function withToken(path) {
    if (!state.token) return path;
    return path + (path.includes("?") ? "&" : "?") + "token=" + encodeURIComponent(state.token);
  }

  class UnauthorizedError extends Error {}

  async function api(path, options = {}) {
    const headers = { "Content-Type": "application/json" };
    if (state.token) headers.Authorization = "Bearer " + state.token;
    const res = await fetch(path, { cache: "no-store", ...options, headers });
    if (res.status === 401) {
      showTokenModal(Boolean(state.token));
      throw new UnauthorizedError("Gateway token required");
    }
    let data;
    try {
      data = await res.json();
    } catch (_) {
      throw new Error("Request failed: " + res.status);
    }
    if (!res.ok && !data.error) throw new Error("Request failed: " + res.status);
    return data;
  }

  // For endpoints newer gateways add: resolves to null on 404 (feature absent)
  // so callers can hide that feature; otherwise behaves like api().
  async function apiOptional(path, options = {}) {
    const headers = { "Content-Type": "application/json" };
    if (state.token) headers.Authorization = "Bearer " + state.token;
    const res = await fetch(path, { cache: "no-store", ...options, headers });
    if (res.status === 404 || res.status === 405 || res.status === 501) return null;
    if (res.status === 401) {
      showTokenModal(Boolean(state.token));
      throw new UnauthorizedError("Gateway token required");
    }
    let data;
    try {
      data = await res.json();
    } catch (_) {
      throw new Error("Request failed: " + res.status);
    }
    if (!res.ok && !data.error) throw new Error("Request failed: " + res.status);
    return data;
  }

  // Screen-reader announcement through the polite live region.
  function announce(msg) {
    const region = $("liveRegion");
    if (!region || !msg) return;
    region.textContent = "";
    setTimeout(() => { region.textContent = msg; }, 30);
  }

  // Bottom sheets and dialogs: .modal-backdrop elements toggled by `hidden`.
  // A stack keeps Esc and focus return correct when one sheet opens another.
  const sheetStack = [];

  function openSheet(id, { focus = null, locked = false } = {}) {
    const el = $(id);
    if (!el) return;
    const idx = sheetStack.findIndex((s) => s.id === id);
    if (idx >= 0) sheetStack.splice(idx, 1);
    sheetStack.push({ id, locked, returnTo: document.activeElement });
    el.hidden = false;
    document.body.classList.add("sheet-open");
    const target = (focus && $(focus)) ||
      el.querySelector("[data-autofocus]") ||
      el.querySelector(".close-x, button, input, select, a[href]");
    if (target) setTimeout(() => target.focus({ preventScroll: true }), 30);
    document.dispatchEvent(new CustomEvent("freevpn:sheetopen", { detail: { id } }));
  }

  function closeSheet(id) {
    const entry = id ? sheetStack.find((s) => s.id === id) : sheetStack[sheetStack.length - 1];
    const el = $(id || (entry && entry.id));
    if (el) el.hidden = true;
    if (entry) {
      sheetStack.splice(sheetStack.indexOf(entry), 1);
      if (entry.returnTo && document.contains(entry.returnTo)) {
        try { entry.returnTo.focus({ preventScroll: true }); } catch (_) {}
      }
    }
    if (!document.querySelector(".modal-backdrop:not([hidden])")) {
      document.body.classList.remove("sheet-open");
    }
    if (el) document.dispatchEvent(new CustomEvent("freevpn:sheetclose", { detail: { id: el.id } }));
  }

  // Esc target: the newest open sheet that the user may dismiss.
  function topSheet() {
    for (let i = sheetStack.length - 1; i >= 0; i--) {
      const el = $(sheetStack[i].id);
      if (el && !el.hidden) return sheetStack[i];
    }
    const open = Array.from(document.querySelectorAll(".modal-backdrop:not([hidden])"));
    const last = open[open.length - 1];
    return last ? { id: last.id, locked: last.id === "tokenModal" } : null;
  }

  document.querySelectorAll(".modal-backdrop").forEach((backdrop) => {
    backdrop.addEventListener("click", (e) => {
      const entry = sheetStack.find((s) => s.id === backdrop.id);
      if (entry && entry.locked) return;
      if (e.target === backdrop || e.target.closest("[data-close]")) closeSheet(backdrop.id);
    });
  });

  function showTokenModal(rejected) {
    $("tokenError").hidden = !rejected;
    if (!$("tokenModal").hidden) return;
    openSheet("tokenModal", { focus: "tokenInput", locked: true });
  }

  function showError(msg) {
    const clean = (msg || "").trim();
    if (!clean) {
      $("errorText").textContent = "";
      $("errorBanner").hidden = true;
      return;
    }
    $("errorText").textContent = clean;
    $("errorBanner").hidden = false;
  }

  function drawSparkline() {
    const canvas = $("sparkline");
    const ctx = canvas.getContext("2d");
    const w = canvas.width;
    const h = canvas.height;
    ctx.clearRect(0, 0, w, h);
    const css = getComputedStyle(document.documentElement);
    const cssVar = (name, fallback) => (css.getPropertyValue(name) || "").trim() || fallback;

    ctx.strokeStyle = cssVar("--hairline", "rgba(148,163,184,0.12)");
    ctx.lineWidth = 1;
    for (let y = 14; y < h; y += 18) {
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(w, y);
      ctx.stroke();
    }

    if (state.samples.length < 2) return;
    const maxVal = Math.max(1024, ...state.samples.map((s) => Math.max(s.down, s.up)));

    function plot(key, color, fill) {
      ctx.beginPath();
      state.samples.forEach((s, i) => {
        const x = (i / Math.max(1, state.samples.length - 1)) * w;
        const y = h - 4 - (s[key] / maxVal) * (h - 10);
        if (i === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      });
      ctx.strokeStyle = color;
      ctx.lineWidth = 2;
      ctx.stroke();
      if (fill) {
        ctx.lineTo(w, h);
        ctx.lineTo(0, h);
        ctx.closePath();
        ctx.fillStyle = fill;
        ctx.fill();
      }
    }

    plot("down", cssVar("--emerald", "#34d399"), cssVar("--spark-fill", "rgba(52, 211, 153, 0.14)"));
    plot("up", cssVar("--cyan", "#22d3ee"), null);
  }

  function renderStatus() {
    const st = state.status;
    const running = Boolean(st.running);
    const isDisconnecting = state.action === "disconnecting" || Boolean(st.disconnecting);
    const isConnecting =
      !isDisconnecting &&
      (state.action === "connecting" || state.action === "rotating" || Boolean(st.connecting));
    const busy = isConnecting || isDisconnecting;
    // Quick Tunnel / WireGuard users reach this page outside the tunnel, so only
    // warn when no phone tunnel is active and the request IP is not the VPN IP.
    const deviceBypassed =
      running && !busy && !st.phone_tunnel_active && st.client_protected === false;

    if (running && st.country && state.selectedCountry !== st.country) {
      state.selectedCountry = st.country;
      writeStore("freevpn_country", st.country);
    }
    const code = (running && st.country) ? st.country : state.selectedCountry;
    const countryObj = state.countries.find((c) => c.code === code);
    const countryName = (running && st.country_name) || (countryObj && countryObj.name) || code;

    const visualState = busy ? "busy" : deviceBypassed ? "warn" : running ? "connected" : "";
    $("brandIcon").className = "brand-icon " + visualState;
    $("statusPill").className = "status-pill " + visualState;
    const statusLabel = isDisconnecting
      ? t("status.disconnecting")
      : isConnecting
        ? t("status.connecting")
        : deviceBypassed
          ? t("status.notOnVpn")
          : running
            ? t("status.protected")
            : t("status.unprotected");
    $("statusText").textContent = statusLabel;
    // Announce state changes once (not on every 2.5 s poll).
    const spoken = running && !busy && !deviceBypassed
      ? t("hero.connectedTo", { country: countryName })
      : statusLabel;
    if (spoken !== state.lastAnnounced) {
      if (state.lastAnnounced) announce(spoken);
      state.lastAnnounced = spoken;
    }

    $("powerBtn").className = "power-btn " + visualState;
    $("powerBtn").disabled = busy;
    $("powerBtn").setAttribute("aria-pressed", running ? "true" : "false");
    $("powerBtn").setAttribute("aria-label", running ? t("hero.disconnect") : t("hero.connect"));
    $("powerBtn").title = (running ? t("hero.disconnect") : t("hero.connect")) + " (c)";
    $("powerBtn").querySelector(".power-icon").hidden = busy;
    $("powerSpinner").hidden = !busy;

    $("activeFlag").textContent = flagOf(code);
    $("activeCountry").textContent = countryName;
    const autoMode = running ? isAutoMode(st) : state.selectedProvider === "all";
    const activeName = st.provider_name || providerLabel(st.provider);
    const badge = $("activeProvider");
    if (running) {
      badge.textContent = autoMode ? t("hero.autoWith", { provider: activeName }) : activeName;
    } else {
      badge.textContent = autoMode ? t("hero.autoFastest") : providerLabel(state.selectedProvider);
    }
    const canSwitchToAuto = running && !busy && !autoMode;
    badge.className = "provider-badge" + (autoMode ? " auto" : " pinned") + (canSwitchToAuto ? " switchable" : "");
    badge.disabled = !canSwitchToAuto;
    badge.title = canSwitchToAuto
      ? `Pinned to ${activeName}. Tap to switch back to Auto (fastest provider).`
      : autoMode
        ? "Auto routing: the lowest-latency provider is picked for each country"
        : "";
    $("rotateBtn").title = running && !autoMode
      ? `Rotate to another ${activeName} server`
      : "Rotate to the next fastest provider";

    if (isDisconnecting) {
      $("activeSubtitle").textContent = st.status_detail || t("hero.stopping");
    } else if (isConnecting && st.status_detail) {
      $("activeSubtitle").textContent = st.status_detail;
    } else if (isConnecting) {
      $("activeSubtitle").textContent = t("hero.connectingTo", { country: countryName });
    } else if (running) {
      const subParts = [st.city, st.hostname].filter(Boolean);
      $("activeSubtitle").textContent = subParts.join(" · ") || st.server || t("hero.connected");
    } else if (countryObj) {
      const fastest = countryObj.best_provider
        ? " · " + t("hero.fastest", { provider: providerLabel(countryObj.best_provider) })
        : "";
      const ping = countryObj.best_ping_ms ? ` ${countryObj.best_ping_ms} ms` : "";
      $("activeSubtitle").textContent = t("hero.serversAvailable", { n: countryObj.servers }) + fastest + ping;
    } else {
      $("activeSubtitle").textContent = t("hero.ready");
    }

    const ipEl = $("ipValue");
    const noticeEl = $("deviceNotice");
    if (isDisconnecting) {
      $("ipLabel").textContent = t("hero.status");
      ipEl.textContent = t("status.disconnecting");
      ipEl.className = "ip-value";
      noticeEl.hidden = true;
    } else if (isConnecting) {
      $("ipLabel").textContent = t("hero.status");
      ipEl.textContent = t("status.connecting");
      ipEl.className = "ip-value";
      noticeEl.hidden = true;
    } else if (deviceBypassed) {
      $("ipLabel").textContent = t("hero.yourIp");
      ipEl.textContent = st.client_ip || "Not routed through VPN";
      ipEl.className = "ip-value mono";
      noticeEl.textContent =
        `Phone not connected: the gateway is in ${countryName} (${st.ip}), but this device is ` +
        "not using it. Tap here for the 2-tap Phone Setup.";
      noticeEl.hidden = false;
    } else if (running && st.ip) {
      $("ipLabel").textContent = t("hero.publicIp");
      ipEl.textContent = st.ip;
      ipEl.className = "ip-value mono";
      noticeEl.hidden = true;
    } else {
      $("ipLabel").textContent = t("hero.status");
      ipEl.textContent = running ? t("hero.verifying") : t("hero.notConnected");
      ipEl.className = "ip-value";
      noticeEl.hidden = true;
    }
    $("copyIpBtn").hidden = !(running && !busy && !deviceBypassed && st.ip);
    $("rotateBtn").hidden = !running || busy;

    const now = Date.now() / 1000;
    if (running) {
      const bin = Number(st.bytes_in) || 0;
      const bout = Number(st.bytes_out) || 0;
      if (state.lastSampleAt !== null && now > state.lastSampleAt) {
        const dt = now - state.lastSampleAt;
        const down = Math.max(0, (bin - state.lastBytesIn) / dt);
        const up = Math.max(0, (bout - state.lastBytesOut) / dt);
        $("downRate").textContent = fmtRate(down);
        $("upRate").textContent = fmtRate(up);
        state.samples.push({ down, up });
        if (state.samples.length > 45) state.samples.shift();
        drawSparkline();
      }
      state.lastBytesIn = bin;
      state.lastBytesOut = bout;
      state.lastSampleAt = now;
      $("totalsPill").textContent = `↓ ${fmtBytes(bin)} / ↑ ${fmtBytes(bout)}`;
      $("pingPill").textContent = st.ping_ms ? t("tele.ping", { ms: st.ping_ms }) : t("tele.pingNone");
    } else {
      state.lastSampleAt = null;
      state.samples = [];
      $("downRate").textContent = "0 B/s";
      $("upRate").textContent = "0 B/s";
      $("totalsPill").textContent = "↓ 0 B / ↑ 0 B";
      $("pingPill").textContent = t("tele.pingNone");
      drawSparkline();
    }

    const ks = st.killswitch !== false;
    $("killSwitchToggle").checked = ks;
    $("ksPill").textContent = ks ? t("tele.ksOn") : t("tele.ksOff");
    $("ksPill").className = "pill" + (ks ? " ok" : "");

    const tunnelOn = Boolean(st.tunnel_connected);
    const wgConnected = Boolean(st.wg_peer_connected);
    const tsRunning = Boolean(st.ts_running);
    const pillText = tunnelOn
      ? t("tele.tunnelOn")
      : wgConnected
        ? t("tele.wgOn")
        : tsRunning
          ? t("tele.tsOn")
          : t("tele.setupPhone");
    $("wgPill").textContent = pillText;
    $("wgPill").className = "pill pill-btn" + (tunnelOn || wgConnected || tsRunning ? " ok" : "");

    $("quickStart").hidden = state.quickStartDismissed || tunnelOn || wgConnected || tsRunning;

    const wgBanner = $("wgLiveBanner");
    wgBanner.textContent = wgConnected ? "WireGuard connected!" : "Waiting for WireGuard handshake...";
    wgBanner.className = "wg-live-banner" + (wgConnected ? " connected" : "");
    renderTunnelBanner();

    if (st.error) {
      showError(st.error);
    } else if (running) {
      showError("");
    }
    renderFavStrip();
  }

  function renderProviders() {
    const container = $("providerPills");
    const total = state.providers.reduce((sum, p) => sum + (p.server_count || 0), 0);
    const items = [
      { id: "all", label: total ? `${t("prov.autoAll")} ${total}` : t("prov.autoAll") },
      ...state.providers.map((p) => ({ id: p.id, label: `${p.name} ${p.server_count || 0}` })),
    ];
    container.innerHTML = "";
    items.forEach((item) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "prov-pill" + (item.id === "all" ? " auto" : "") + (state.selectedProvider === item.id ? " active" : "");
      btn.setAttribute("aria-pressed", state.selectedProvider === item.id ? "true" : "false");
      btn.textContent = item.label;
      btn.title = item.id === "all"
        ? "Auto: connect to the lowest-latency provider in each country"
        : `Only use ${item.label.replace(/ \d+$/, "")}`;
      btn.onclick = () => {
        state.selectedProvider = item.id;
        state.serversByCountry = {};
        state.providerDetails = {};
        renderProviders();
        renderCountries();
        renderStatus();
        const active = container.querySelector(".prov-pill.active");
        if (active) active.focus();
        if (state.expandedCountry) loadServers(state.expandedCountry);
      };
      container.appendChild(btn);
    });
  }

  function visibleCountries() {
    const q = state.search.trim().toLowerCase();
    return state.countries.filter((c) => {
      if (state.selectedProvider !== "all" && !(c.providers || []).includes(state.selectedProvider)) {
        return false;
      }
      if (!q) return true;
      return (
        c.name.toLowerCase().includes(q) ||
        c.code.toLowerCase().includes(q) ||
        (c.region || "").toLowerCase().includes(q) ||
        (c.providers || []).some((p) => p.toLowerCase().includes(q) || providerLabel(p).toLowerCase().includes(q))
      );
    });
  }

  function renderProviderChooser(c, drawer) {
    const st = state.status;
    const connectedHere = Boolean(st.running) && st.country === c.code;
    const autoHere = connectedHere && isAutoMode(st);
    const details = countryProviderDetails(c);
    const fastest = details[0];
    const busy = Boolean(state.action);

    const head = document.createElement("div");
    head.className = "chooser-head";
    head.innerHTML = '<span class="chooser-title">Choose provider</span>';
    const reping = document.createElement("button");
    reping.className = "chip-btn mini";
    reping.type = "button";
    reping.textContent = state.probingCountry === c.code ? "Pinging..." : "Re-ping";
    reping.disabled = state.probingCountry === c.code;
    reping.onclick = (e) => {
      e.stopPropagation();
      rePing(c.code);
    };
    head.appendChild(reping);
    drawer.appendChild(head);

    const grid = document.createElement("div");
    grid.className = "provider-chooser";

    const auto = document.createElement("button");
    auto.type = "button";
    auto.className = "route-card auto" + (autoHere ? " active" : "");
    auto.disabled = busy;
    const fastestLine = fastest
      ? `Fastest: ${escapeHtml(fastest.name || providerLabel(fastest.id))}${fastest.best_ping_ms ? " · " + escapeHtml(fmtPing(fastest.best_ping_ms)) : ""}`
      : "Lowest latency provider";
    auto.innerHTML = `
      <span class="route-name">⚡ Auto (Fastest)</span>
      <span class="route-sub">${fastestLine}</span>
    `;
    auto.onclick = (e) => {
      e.stopPropagation();
      connectCountry(c.code, "auto");
    };
    grid.appendChild(auto);

    details.forEach((d, idx) => {
      const pinnedHere = connectedHere && !isAutoMode(st) && st.provider === d.id;
      const chip = document.createElement("button");
      chip.type = "button";
      const cls = String(d.id).replace(/[^a-z0-9-]/gi, "");
      chip.className = `route-card ${cls}` + (pinnedHere ? " active" : "") + (d.reachable === false ? " down" : "");
      chip.disabled = busy;
      const ping = d.reachable === false
        ? '<span class="ping-badge ping-bad">down</span>'
        : d.best_ping_ms
          ? `<span class="ping-badge ${pingClass(d.best_ping_ms)}">${escapeHtml(fmtPing(d.best_ping_ms))}</span>`
          : '<span class="ping-badge">--</span>';
      const count = d.servers ? ` <span class="route-count">(${escapeHtml(d.servers)})</span>` : "";
      chip.innerHTML = `
        <span class="route-name">${escapeHtml(d.name || providerLabel(d.id))}${count}</span>
        <span class="route-sub">${ping}${idx === 0 && d.best_ping_ms ? ' <span class="fastest-tag">fastest</span>' : ""}</span>
      `;
      chip.title = `Connect to ${c.name} using ${d.name || providerLabel(d.id)} only`;
      chip.onclick = (e) => {
        e.stopPropagation();
        connectCountry(c.code, d.id);
      };
      grid.appendChild(chip);
    });
    drawer.appendChild(grid);
  }

  function renderCountries() {
    const list = $("countryList");
    const filtered = visibleCountries();

    if (!filtered.length) {
      list.innerHTML = `<div class="empty-msg">${escapeHtml(t("list.empty"))}</div>`;
      return;
    }

    // Keep keyboard focus on the same control across re-renders.
    const focused = document.activeElement;
    const focusKey = focused && list.contains(focused) ? focused.dataset.focusKey : null;

    // Rows may appear twice (Favorites and their region); key on the group too.
    const groups = [];
    const favs = filtered.filter((c) => state.favorites.has(c.code));
    if (favs.length) groups.push({ key: "fav", label: t("list.favorites"), items: favs });
    const byRegion = {};
    filtered.forEach((c) => {
      const reg = c.region || "Other";
      if (!byRegion[reg]) {
        byRegion[reg] = { key: reg, label: reg, items: [] };
        groups.push(byRegion[reg]);
      }
      byRegion[reg].items.push(c);
    });

    list.innerHTML = "";
    groups.forEach(({ key: groupKey, label: region, items }) => {
      const hdr = document.createElement("div");
      hdr.className = "region-header";
      hdr.setAttribute("role", "heading");
      hdr.setAttribute("aria-level", "3");
      hdr.textContent = region;
      list.appendChild(hdr);

      items.forEach((c) => {
        const row = document.createElement("div");
        const isSel = c.code === (state.status.running ? state.status.country : state.selectedCountry);
        row.className = "country-row" + (isSel ? " selected" : "");
        // Tapping a country connects in Auto (lowest latency) mode unless a
        // single provider filter is selected at the top.
        row.onclick = () => connectCountry(c.code);
        row.tabIndex = 0;
        row.setAttribute("role", "button");
        row.dataset.focusKey = `${groupKey}:${c.code}:row`;
        row.onkeydown = (e) => {
          if (e.target !== row || (e.key !== "Enter" && e.key !== " ")) return;
          e.preventDefault();
          connectCountry(c.code);
        };
        row.title = state.selectedProvider === "all"
          ? `Connect to ${c.name} using the fastest provider`
          : `Connect to ${c.name} using ${providerLabel(state.selectedProvider)}`;
        const pingText = c.best_ping_ms ? `, ${fmtPing(c.best_ping_ms)}` : "";
        row.setAttribute("aria-label", t("list.connectTo", { country: c.name }) + pingText);
        if (isSel) row.setAttribute("aria-current", "true");

        const details = countryProviderDetails(c);
        const fastestId = c.best_provider || (details[0] && details[0].best_ping_ms ? details[0].id : null);
        const tags = details
          .map((d) => {
            const cls = String(d.id).replace(/[^a-z0-9-]/gi, "");
            const fast = d.id === fastestId ? " fastest" : "";
            return `<span class="mini-tag ${cls}${fast}">${escapeHtml(d.name || providerLabel(d.id))}</span>`;
          })
          .join("");
        const ping = c.best_ping_ms
          ? `<span class="ping-badge ${pingClass(c.best_ping_ms)}" title="${c.latency_measured ? "Measured from the gateway" : "Reported by the provider"}">${escapeHtml(fmtPing(c.best_ping_ms))}</span>`
          : "";

        row.innerHTML = `
          <span class="flag">${flagOf(c.code)}</span>
          <div class="country-main">
            <div class="country-title">${escapeHtml(c.name)} <span class="country-count">${escapeHtml(c.servers)}</span></div>
            <div class="country-tags">${tags}</div>
          </div>
          ${ping}
        `;

        const isFav = state.favorites.has(c.code);
        const star = document.createElement("button");
        star.type = "button";
        star.className = "star-btn" + (isFav ? " fav" : "");
        star.textContent = isFav ? "★" : "☆";
        star.dataset.focusKey = `${groupKey}:${c.code}:star`;
        star.setAttribute("aria-pressed", isFav ? "true" : "false");
        star.setAttribute("aria-label", t(isFav ? "fav.remove" : "fav.add", { country: c.name }));
        star.title = star.getAttribute("aria-label");
        star.onclick = (e) => {
          e.stopPropagation();
          toggleFavorite(c.code);
        };

        const expanded = state.expandedCountry === c.code;
        const exp = document.createElement("button");
        exp.type = "button";
        exp.className = "expand-btn";
        exp.textContent = expanded ? "⌄" : "›";
        exp.title = t("list.expand", { country: c.name });
        exp.dataset.focusKey = `${groupKey}:${c.code}:exp`;
        exp.setAttribute("aria-label", exp.title);
        exp.setAttribute("aria-expanded", expanded ? "true" : "false");
        exp.onclick = (e) => {
          e.stopPropagation();
          if (state.expandedCountry === c.code) {
            state.expandedCountry = null;
            renderCountries();
          } else {
            state.expandedCountry = c.code;
            renderCountries();
            loadServers(c.code);
          }
        };

        row.appendChild(star);
        row.appendChild(exp);
        list.appendChild(row);

        if (state.expandedCountry === c.code) {
          const drawer = document.createElement("div");
          drawer.className = "server-drawer";
          renderProviderChooser(c, drawer);

          const label = document.createElement("div");
          label.className = "chooser-title servers-title";
          label.textContent = "Servers (lowest latency first)";
          drawer.appendChild(label);

          const servers = state.serversByCountry[c.code];
          if (!servers) {
            drawer.insertAdjacentHTML("beforeend", '<div class="server-meta">Measuring latency...</div>');
          } else if (!servers.length) {
            drawer.insertAdjacentHTML("beforeend", '<div class="server-meta">No servers found</div>');
          } else {
            servers.slice(0, 12).forEach((s) => {
              const item = document.createElement("div");
              item.className = "server-item" + (s.reachable === false ? " down" : "");
              const rtt = s.reachable === false
                ? '<span class="ping-badge ping-bad">down</span>'
                : s.ping_ms
                  ? `<span class="ping-badge ${pingClass(s.ping_ms)}">${escapeHtml(fmtPing(s.ping_ms))}</span>`
                  : "";
              item.innerHTML = `
                <div>
                  <div><strong>${escapeHtml(s.hostname || s.ip)}</strong></div>
                  <div class="server-meta">${escapeHtml(s.provider_name)} · ${escapeHtml((s.proto || "udp").toUpperCase())}:${escapeHtml(s.port)}${s.measured_ping_ms ? " · measured" : ""}</div>
                </div>
                ${rtt}
              `;
              item.onclick = () => connectCountry(c.code, s.provider, s.id);
              item.tabIndex = 0;
              item.setAttribute("role", "button");
              item.onkeydown = (e) => {
                if (e.key !== "Enter" && e.key !== " ") return;
                e.preventDefault();
                connectCountry(c.code, s.provider, s.id);
              };
              drawer.appendChild(item);
            });
          }
          list.appendChild(drawer);
        }
      });
    });

    if (focusKey) {
      // The same country may have left the Favorites group; fall back to its region row.
      const suffix = ":" + focusKey.split(":").slice(-2).join(":");
      const again = list.querySelector(`[data-focus-key="${CSS.escape(focusKey)}"]`) ||
        [...list.querySelectorAll("[data-focus-key]")].find((el) => el.dataset.focusKey.endsWith(suffix));
      if (again) again.focus({ preventScroll: true });
    }
  }

  // Fold a per-country latency payload into the country list and drawer caches.
  function applyCountryLatency(code, res, { fullProviders = false } = {}) {
    if (!res || !res.ok) return;
    state.serversByCountry[code] = res.servers || [];
    const incoming = res.providers || [];
    const row = state.countries.find((c) => c.code === code);
    if (fullProviders || state.selectedProvider === "all") {
      state.providerDetails[code] = incoming;
      if (row && incoming.length) {
        const best = incoming[0];
        row.provider_details = incoming;
        row.providers = incoming.map((p) => p.id);
        row.best_provider = best.id;
        row.best_ping_ms = best.best_ping_ms || null;
        row.latency_measured = Boolean(best.measured_ping_ms);
      }
    } else if (incoming.length) {
      const existing = row ? countryProviderDetails(row) : (state.providerDetails[code] || []);
      const byId = new Map(incoming.map((p) => [p.id, p]));
      const merged = existing.map((p) => byId.get(p.id) || p);
      incoming.forEach((p) => {
        if (!merged.some((m) => m.id === p.id)) merged.push(p);
      });
      state.providerDetails[code] = merged;
    }
  }

  async function loadServers(code) {
    try {
      const qs = new URLSearchParams({ country: code, limit: "20", probe: "1" });
      if (state.selectedProvider !== "all") qs.set("provider", state.selectedProvider);
      const res = await api("/api/servers?" + qs.toString());
      applyCountryLatency(code, res);
      renderCountries();
      renderStatus();
    } catch (err) {
      if (!(err instanceof UnauthorizedError)) showError(err.message);
    }
  }

  async function rePing(code) {
    if (state.probingCountry) return;
    state.probingCountry = code;
    renderCountries();
    try {
      const body = { country: code, force: true };
      if (state.selectedProvider !== "all") body.provider = state.selectedProvider;
      applyCountryLatency(
        code,
        await api("/api/probe", { method: "POST", body: JSON.stringify(body) }),
        { fullProviders: body.provider === undefined }
      );
    } catch (err) {
      if (!(err instanceof UnauthorizedError)) showError(err.message);
    } finally {
      state.probingCountry = null;
      renderCountries();
      renderStatus();
    }
  }

  // Measure a handful of countries (favorites and what is on screen first).
  async function pingCountries({ force = false, quiet = false } = {}) {
    if (state.pinging) return;
    const codes = [];
    const add = (code) => { if (code && !codes.includes(code)) codes.push(code); };
    add(state.status.running ? state.status.country : state.selectedCountry);
    state.favorites.forEach(add);
    visibleCountries().forEach((c) => add(c.code));
    state.pinging = true;
    $("pingBtn").disabled = true;
    $("pingBtn").textContent = t("search.pinging");
    try {
      const res = await api("/api/probe", {
        method: "POST",
        body: JSON.stringify({ countries: codes.slice(0, 12), force }),
      });
      if (res.ok && Array.isArray(res.countries)) {
        state.countries = res.countries;
        state.providerDetails = {};
        renderCountries();
        renderStatus();
      }
    } catch (err) {
      if (!quiet && !(err instanceof UnauthorizedError)) showError(err.message);
    } finally {
      state.pinging = false;
      $("pingBtn").disabled = false;
      $("pingBtn").textContent = t("search.ping");
    }
  }

  // -- favorites ------------------------------------------------------------
  // Newer gateways store favorites server-side (/api/favorites) so every phone
  // shares them. Older ones 404 and we keep the per-device localStorage list.

  function localFavoriteItems() {
    return [...state.favorites].map((code) => ({ country: code, provider: null, label: "" }));
  }

  function applyFavoriteItems(items) {
    state.favoriteItems = (items || [])
      .filter((f) => f && f.country)
      .map((f) => ({
        country: String(f.country).toUpperCase(),
        provider: f.provider || null,
        label: f.label || "",
      }));
    state.favorites = new Set(state.favoriteItems.map((f) => f.country));
  }

  async function loadFavorites() {
    let res = null;
    try {
      res = await apiOptional("/api/favorites");
    } catch (err) {
      if (err instanceof UnauthorizedError) return;
    }
    if (!res || !res.ok || !Array.isArray(res.favorites)) {
      state.favoritesRemote = false;
      state.favoriteItems = localFavoriteItems();
      renderFavStrip(true);
      return;
    }
    state.favoritesRemote = true;
    const local = [...state.favorites];
    applyFavoriteItems(res.favorites);
    // One-time upload of favorites starred before the gateway supported them.
    if (readStore("freevpn_favs_synced", "") !== "1") {
      for (const code of local) {
        if (state.favorites.has(code)) continue;
        try {
          const up = await api("/api/favorites", {
            method: "POST",
            body: JSON.stringify({ action: "add", country: code }),
          });
          if (up && up.ok && Array.isArray(up.favorites)) applyFavoriteItems(up.favorites);
        } catch (_) {
          break;
        }
      }
      writeStore("freevpn_favs_synced", "1");
    }
    writeStore("freevpn_favs", JSON.stringify([...state.favorites]));
    renderFavStrip(true);
    renderCountries();
  }

  async function toggleFavorite(code, provider = null) {
    const adding = !state.favorites.has(code);
    if (!state.favoritesRemote) {
      if (adding) state.favorites.add(code);
      else state.favorites.delete(code);
      writeStore("freevpn_favs", JSON.stringify([...state.favorites]));
      state.favoriteItems = localFavoriteItems();
      renderCountries();
      renderFavStrip(true);
      return;
    }
    const targets = adding
      ? [{ country: code, provider }]
      : state.favoriteItems.filter((f) => f.country === code);
    try {
      for (const fav of targets) {
        const body = { action: adding ? "add" : "remove", country: fav.country };
        if (fav.provider) body.provider = fav.provider;
        const res = await api("/api/favorites", { method: "POST", body: JSON.stringify(body) });
        if (res && res.ok && Array.isArray(res.favorites)) applyFavoriteItems(res.favorites);
        else if (res && res.error) throw new Error(res.error);
      }
      writeStore("freevpn_favs", JSON.stringify([...state.favorites]));
    } catch (err) {
      if (!(err instanceof UnauthorizedError)) showError(err.message);
    }
    renderCountries();
    renderFavStrip(true);
  }

  function renderFavStrip(force = false) {
    const wrap = $("favStrip");
    const list = $("favStripList");
    if (!wrap || !list) return;
    const items = state.favoriteItems;
    const st = state.status;
    const activeCode = st.running ? st.country : null;
    const key = JSON.stringify([items, activeCode, Boolean(state.action), I18N.lang(), state.countries.length]);
    if (!force && key === state.favStripKey) return;
    state.favStripKey = key;
    wrap.hidden = !items.length;
    list.innerHTML = "";
    items.forEach((f) => {
      const c = state.countries.find((x) => x.code === f.country);
      const name = f.label || (c && c.name) || f.country;
      const chip = document.createElement("button");
      chip.type = "button";
      chip.setAttribute("role", "listitem");
      const active = activeCode === f.country &&
        (!f.provider || (!isAutoMode(st) && st.provider === f.provider));
      chip.className = "fav-chip" + (active ? " active" : "");
      chip.disabled = Boolean(state.action);
      const prov = f.provider ? `<span class="fav-prov">${escapeHtml(providerLabel(f.provider))}</span>` : "";
      chip.innerHTML = `<span class="flag" aria-hidden="true">${flagOf(f.country)}</span>` +
        `<span class="fav-name">${escapeHtml(name)}</span>${prov}`;
      const label = f.provider ? `${name}, ${providerLabel(f.provider)}` : name;
      chip.setAttribute("aria-label", t("fav.connect", { label }));
      if (active) chip.setAttribute("aria-current", "true");
      chip.onclick = () => connectCountry(f.country, f.provider || null);
      list.appendChild(chip);
    });
  }

  function sleep(ms) {
    return new Promise((r) => setTimeout(r, ms));
  }

  // Poll fast until the gateway finishes connecting/disconnecting. Each poll is a
  // short request, so mobile Safari never hits a long-request timeout.
  async function waitForTransition() {
    const deadline = Date.now() + TRANSITION_TIMEOUT_MS;
    let failures = 0;
    while (Date.now() < deadline) {
      await sleep(POLL_BUSY_MS);
      try {
        state.status = await api("/api/status");
        failures = 0;
        renderStatus();
        if (!state.status.connecting && !state.status.disconnecting) return true;
      } catch (err) {
        if (err instanceof UnauthorizedError) return false;
        failures += 1; // route switches can drop a request or two; keep polling
        if (failures > 20) return false;
      }
    }
    return false;
  }

  async function runTransition(action, path, body, expectRunning) {
    if (state.action) return;
    state.action = action;
    showError("");
    renderStatus();
    renderCountries();
    try {
      try {
        state.status = await api(path, { method: "POST", body: JSON.stringify({ ...body, async: true }) });
        renderStatus();
      } catch (err) {
        if (err instanceof UnauthorizedError) return;
        // The request may have landed even if the response was lost.
      }
      const settled = await waitForTransition();
      const st = state.status;
      if (st.error) showError(st.error);
      else if (!settled) showError(t("err.slow"));
      else if (Boolean(st.running) === expectRunning) showError("");
    } finally {
      state.action = null;
      renderStatus();
      renderCountries();
    }
  }

  // provider: "auto" = lowest latency, an id = pin that provider, null = follow
  // the top filter (Auto unless a single provider is selected).
  function connectCountry(code, provider = null, serverId = null) {
    if (state.action) return;
    state.selectedCountry = code;
    writeStore("freevpn_country", code);
    const chosen = provider || (state.selectedProvider === "all" ? "auto" : state.selectedProvider);
    return runTransition("connecting", "/api/connect", {
      country: code,
      provider: chosen,
      server_id: serverId,
      killswitch: $("killSwitchToggle").checked,
    }, true);
  }

  function disconnect() {
    return runTransition("disconnecting", "/api/disconnect", {}, false);
  }

  // No provider override: Auto rotates across providers, pinned stays pinned.
  function rotate() {
    return runTransition("rotating", "/api/rotate", {}, true);
  }

  function schedulePoll(delay) {
    clearTimeout(state.pollTimer);
    if (document.hidden) return;
    state.pollTimer = setTimeout(pollStatus, delay);
  }

  async function pollStatus() {
    if (document.hidden || !$("tokenModal").hidden) return;
    try {
      if (!state.action) {
        state.status = await api("/api/status");
        renderStatus();
      }
    } catch (_) {}
    const busy = state.status.connecting || state.status.disconnecting;
    schedulePoll(busy ? POLL_BUSY_MS : POLL_IDLE_MS);
  }

  async function loadAll() {
    try {
      const [st, provs, countries] = await Promise.all([
        api("/api/status"),
        api("/api/providers"),
        api("/api/countries"),
      ]);
      state.status = st;
      state.providers = provs.providers || [];
      state.countries = countries.countries || [];
      if (!st.error) showError("");
      renderStatus();
      renderProviders();
      renderCountries();
      // Fill in measured latency in the background without blocking the UI.
      pingCountries({ quiet: true });
    } catch (err) {
      if (!(err instanceof UnauthorizedError)) showError(err.message);
    }
    schedulePoll(POLL_IDLE_MS);
  }

  async function loadWireGuardConfig(endpointHost = "") {
    $("qrBox").innerHTML = '<div class="empty-msg">Generating QR code...</div>';
    try {
      const qs = endpointHost ? "?endpoint=" + encodeURIComponent(endpointHost) : "";
      const res = await api("/api/wireguard/config" + qs);
      state.wgConfigText = res.config || "";
      state.wgEndpoint = res.endpoint || "";
      $("customEndpointInput").value = res.endpoint || "";
      $("downloadConfBtn").href = withToken("/api/wireguard/config?download=1" +
        (endpointHost ? "&endpoint=" + encodeURIComponent(endpointHost) : ""));

      const presets = $("endpointPresets");
      presets.innerHTML = "";
      (res.presets || []).forEach((p) => {
        const btn = document.createElement("button");
        btn.className = "chip-btn" + (res.endpoint === p.endpoint ? " active" : "");
        btn.textContent = p.label;
        btn.onclick = () => loadWireGuardConfig(p.host);
        presets.appendChild(btn);
      });

      if (res.qr_svg) {
        $("qrBox").innerHTML = res.qr_svg;
      } else {
        $("qrBox").innerHTML = '<div class="empty-msg">Endpoint too long for QR; use Download .conf below.</div>';
      }
    } catch (err) {
      $("qrBox").innerHTML = `<div class="empty-msg">${escapeHtml(err.message)}</div>`;
    }
  }

  $("powerBtn").onclick = () => {
    if (state.status.running) disconnect();
    else connectCountry(state.selectedCountry);
  };
  $("rotateBtn").onclick = rotate;
  $("activeProvider").onclick = () => {
    const st = state.status;
    if (st.running && !isAutoMode(st) && !state.action) connectCountry(st.country, "auto");
  };
  $("pingBtn").onclick = () => pingCountries({ force: true });
  $("refreshBtn").onclick = loadAll;
  $("dismissErrorBtn").onclick = () => showError("");
  $("searchInput").oninput = (e) => {
    state.search = e.target.value;
    renderCountries();
  };

  $("copyIpBtn").onclick = async () => {
    if (!state.status.ip) return;
    try {
      await navigator.clipboard.writeText(state.status.ip);
      $("copyIpBtn").textContent = "Copied";
      setTimeout(() => { $("copyIpBtn").textContent = "Copy"; }, 1400);
    } catch (_) {}
  };

  $("killSwitchToggle").onchange = async (e) => {
    try {
      state.status = await api("/api/killswitch", {
        method: "POST",
        body: JSON.stringify({ enabled: e.target.checked }),
      });
      renderStatus();
    } catch (err) {
      showError(err.message);
    }
  };

  $("speedTestBtn").onclick = async () => {
    $("speedTestBtn").disabled = true;
    $("speedTestBtn").textContent = "Testing...";
    try {
      const res = await api("/api/speedtest", { method: "POST", body: "{}" });
      if (res.ok) {
        $("speedTestLine").textContent = `Speed Test: ${res.download_mbps} Mbps · ${res.latency_ms} ms (${res.country_code || "?"})`;
        $("speedTestLine").hidden = false;
      } else {
        showError(res.error || "Speed test failed");
      }
    } catch (err) {
      showError(err.message);
    } finally {
      $("speedTestBtn").disabled = false;
      $("speedTestBtn").textContent = "Speed Test";
    }
  };

  function renderTailscale(ts) {
    const banner = $("tsLiveBanner");
    const authBox = $("tsAuthBox");
    const connectBtn = $("tsConnectBtn");
    if (!ts || !ts.ts_installed) {
      banner.textContent = "Tailscale binary not found in container.";
      banner.className = "wg-live-banner";
      authBox.hidden = true;
      return;
    }
    if (ts.ts_running) {
      const ip = ts.ts_ip ? ` (${ts.ts_ip})` : "";
      banner.textContent = `Tailscale Exit Node Online: ${ts.ts_hostname || "freevpn-gateway"}${ip}`;
      banner.className = "wg-live-banner connected";
      connectBtn.textContent = "Re-apply Exit Node";
      authBox.hidden = true;
    } else if (ts.ts_auth_url) {
      banner.textContent = "Sign in to link freevpn-gateway to your Tailscale account:";
      banner.className = "wg-live-banner";
      connectBtn.textContent = "Connect Tailscale";
      $("tsAuthLink").href = ts.ts_auth_url;
      $("tsQrBox").innerHTML = ts.ts_auth_qr_svg || "";
      authBox.hidden = false;
    } else {
      banner.textContent = ts.ts_error || `Tailscale state: ${ts.ts_state || "NeedsLogin"}`;
      banner.className = "wg-live-banner";
      connectBtn.textContent = "Connect Tailscale";
      authBox.hidden = true;
    }
  }

  async function tailscaleAction(path, method = "GET") {
    try {
      const opts = method === "POST" ? { method: "POST", body: "{}" } : {};
      renderTailscale(await api(path, opts));
    } catch (err) {
      $("tsLiveBanner").textContent = err.message;
    }
  }

  // -- Quick Tunnel ---------------------------------------------------------

  function renderTunnelBanner() {
    const banner = $("tunnelLiveBanner");
    const st = state.status;
    if (st.tunnel_connected) {
      const n = Number(st.tunnel_active_conns) || 0;
      banner.textContent = "Quick Tunnel Connected" + (n ? ` · ${n} active` : "");
      banner.className = "wg-live-banner connected";
    } else if (st.tunnel_ready === false) {
      banner.textContent = "Quick Tunnel engine (sing-box) is not running on the gateway.";
      banner.className = "wg-live-banner";
    } else {
      banner.textContent = "Ready — works anywhere, no Tailscale";
      banner.className = "wg-live-banner ready";
    }
  }

  async function loadTunnelConfig() {
    const qs = state.tunnelOrigin ? "?origin=" + encodeURIComponent(state.tunnelOrigin) : "";
    try {
      const cfg = await api("/api/tunnel/config" + qs);
      state.tunnel = cfg;
      $("tunnelOriginChip").textContent = cfg.origin || window.location.origin;
      $("originInput").value = cfg.origin || "";
      $("tunnelLanNote").hidden = !cfg.is_lan;
      const links = cfg.deep_links || {};
      $("openHiddifyBtn").href = links.hiddify || "#";
      $("openStreisandBtn").href = links.streisand || "#";
      $("openSingboxBtn").href = links.singbox || "#";
      $("tunnelQrBox").innerHTML = cfg.qr_svg ||
        '<div class="empty-msg">Address too long for a QR code; use Copy Link.</div>';
    } catch (err) {
      $("tunnelOriginChip").textContent = window.location.origin;
      if (!(err instanceof UnauthorizedError)) showError(err.message);
    }
  }

  // -- Direct OpenVPN -------------------------------------------------------

  function fillOvpnCountries() {
    const sel = $("ovpnCountrySelect");
    const current = sel.value || state.selectedCountry;
    const items = state.countries.length
      ? state.countries
      : [{ code: state.selectedCountry, name: state.selectedCountry }];
    sel.innerHTML = items
      .map((c) => `<option value="${escapeHtml(c.code)}">${flagOf(c.code)} ${escapeHtml(c.name)}</option>`)
      .join("");
    sel.value = items.some((c) => c.code === current) ? current : items[0].code;
  }

  async function loadOvpnProfile() {
    const country = $("ovpnCountrySelect").value || state.selectedCountry;
    const banner = $("ovpnLoginBanner");
    banner.textContent = "Preparing profile...";
    banner.className = "wg-live-banner";
    $("ovpnQrBox").innerHTML = '<div class="empty-msg">Generating QR code...</div>';
    const dl = "/api/ovpn/profile?country=" + encodeURIComponent(country) + "&download=1";
    $("downloadOvpnBtn").href = withToken(dl);
    try {
      const res = await api("/api/ovpn/profile?country=" + encodeURIComponent(country));
      if (!res.ok) {
        banner.textContent = res.error || "No profile available for this country.";
        $("ovpnQrBox").innerHTML = "";
        return;
      }
      banner.textContent = res.requires_login
        ? `${res.provider_name}: public login ${res.username} / ${res.password} — save once`
        : `${res.provider_name}: zero login needed — cert included`;
      banner.className = "wg-live-banner" + (res.requires_login ? "" : " connected");
      $("ovpnQrBox").innerHTML = res.qr_svg ||
        '<div class="empty-msg">Use Download .ovpn on the phone.</div>';
    } catch (err) {
      banner.textContent = err.message;
      $("ovpnQrBox").innerHTML = "";
    }
  }

  // -- setup modal ----------------------------------------------------------

  const SETUP_PANELS = { tunnel: "panelTunnel", ovpn: "panelOvpn", wireguard: "panelWireguard" };

  function switchSetupTab(tab) {
    document.querySelectorAll(".setup-tabs .tab-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.tab === tab);
      btn.setAttribute("aria-selected", btn.dataset.tab === tab ? "true" : "false");
    });
    Object.entries(SETUP_PANELS).forEach(([key, id]) => { $(id).hidden = key !== tab; });
    if (tab === "tunnel") loadTunnelConfig();
    else if (tab === "ovpn") {
      fillOvpnCountries();
      loadOvpnProfile();
    } else loadWireGuardConfig();
  }

  function openSetup(tab = "tunnel") {
    openSheet("setupModal", { focus: "closeSetupBtn" });
    switchSetupTab(tab);
  }

  async function copyText(btn, text, label) {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      btn.textContent = "Copied!";
      setTimeout(() => { btn.textContent = label; }, 1400);
    } catch (_) {}
  }

  $("setupBtn").onclick = () => openSetup();
  $("footerSetupBtn").onclick = () => openSetup();
  $("wgPill").onclick = () => openSetup();
  $("deviceNotice").onclick = () => openSetup();
  $("quickStartBtn").onclick = () => openSetup();
  $("dismissQuickStartBtn").onclick = () => {
    state.quickStartDismissed = true;
    writeStore("freevpn_qs_dismissed", "1");
    $("quickStart").hidden = true;
  };
  document.querySelectorAll(".setup-tabs .tab-btn").forEach((btn) => {
    btn.onclick = () => switchSetupTab(btn.dataset.tab);
  });

  $("toggleOriginBtn").onclick = () => { $("originEditor").hidden = !$("originEditor").hidden; };
  $("applyOriginBtn").onclick = () => {
    const value = $("originInput").value.trim().replace(/\/+$/, "");
    if (value && !/^https?:\/\/[^/\s@]+$/i.test(value)) {
      $("originInput").focus();
      return;
    }
    state.tunnelOrigin = value;
    writeStore("freevpn_tunnel_origin", value);
    $("originEditor").hidden = true;
    loadTunnelConfig();
  };
  $("copyVlessBtn").onclick = () =>
    copyText($("copyVlessBtn"), state.tunnel && state.tunnel.vless_uri, "Copy Link");
  $("toggleTunnelQrBtn").onclick = () => {
    const box = $("tunnelQrBox");
    box.hidden = !box.hidden;
    $("toggleTunnelQrBtn").textContent = box.hidden ? "Show QR Code" : "Hide QR Code";
  };

  $("ovpnCountrySelect").onchange = loadOvpnProfile;

  $("legacyTailscale").addEventListener("toggle", () => {
    if ($("legacyTailscale").open) tailscaleAction("/api/tailscale/status");
  });
  $("tsRefreshBtn").onclick = () => tailscaleAction("/api/tailscale/status");
  $("tsLogoutBtn").onclick = () => tailscaleAction("/api/tailscale/logout", "POST");
  $("tsConnectBtn").onclick = async () => {
    $("tsConnectBtn").disabled = true;
    $("tsConnectBtn").textContent = "Starting...";
    try {
      await tailscaleAction("/api/tailscale/up", "POST");
    } finally {
      $("tsConnectBtn").disabled = false;
    }
  };

  $("closeSetupBtn").onclick = () => closeSheet("setupModal");
  $("applyEndpointBtn").onclick = () => loadWireGuardConfig($("customEndpointInput").value.trim());
  $("copyConfBtn").onclick = () => copyText($("copyConfBtn"), state.wgConfigText, "Copy Config");

  $("tokenForm").onsubmit = (e) => {
    e.preventDefault();
    const value = $("tokenInput").value.trim();
    if (!value) return;
    state.token = value;
    writeStore("freevpn_token", value);
    closeSheet("tokenModal");
    $("tokenInput").value = "";
    loadAll();
  };

  // Hooks for static/sheets.js (devices, history, diagnostics, settings).
  window.FreeVPNApp = {
    state,
    t,
    $,
    api,
    apiOptional,
    UnauthorizedError,
    withToken,
    escapeHtml,
    fmtBytes,
    flagOf,
    providerLabel,
    announce,
    showError,
    copyText,
    openSheet,
    closeSheet,
    topSheet,
    openSetup,
    loadAll,
    rotate,
    toggleConnection: () => {
      if (state.action) return;
      if (state.status.running) disconnect();
      else connectCountry(state.selectedCountry);
    },
    rerender: () => {
      renderStatus();
      renderProviders();
      renderCountries();
      renderFavStrip(true);
    },
  };

  document.addEventListener("visibilitychange", () => {
    if (document.hidden) clearTimeout(state.pollTimer);
    else pollStatus();
  });

  loadAll();
})();
