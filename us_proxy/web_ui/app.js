(() => {
  const PROVIDER_LABELS = {
    vpngate: "VPNGate",
    "vpngate-mirror": "VPNGate Mirror",
    riseup: "RiseupVPN",
    coopvpn: "CoopVPN",
    vpnbook: "VPNBook",
    home: "Home Server",
  };
  const POLL_IDLE_MS = 2500;
  const POLL_BUSY_MS = 1000;
  // First polls after Disconnect: the gateway usually settles within a second.
  const POLL_DISCONNECT_MS = [350, 500];
  // Every API call gives up after these. A keep-alive socket that died with
  // tun0 would otherwise hang Safari or Chrome for about a minute.
  const API_TIMEOUT_MS = 15000;
  const API_TIMEOUTS_MS = {
    "/api/status": 8000,
    "/api/disconnect": 8000,
    "/api/countries": 30000,
    "/api/servers": 30000,
    "/api/ovpn/profile": 30000,
    "/api/speedtest": 45000,
    "/api/probe": 60000,
  };
  const TRANSITION_TIMEOUT_MS = 120000;
  // One-tap countries next to the power button (filtered to what is available).
  const QUICK_COUNTRIES = ["US", "GB", "JP", "SG", "DE"];
  const QUICK_MAX = 8;
  const PAIR_TTL = 300;
  // iOS keeps a downloaded profile for 8 minutes, then deletes it.
  const PROFILE_PENDING_MS = 8 * 60 * 1000;
  const RELAY_DL_KEY = "freevpn_relay_dl"; // written by static/install.js
  // Phone Setup version this browser finished. Never stored ("0") means it
  // was set up before gateways asked for one, so it goes through setup again.
  const SETUP_VERSION_KEY = "freevpn_setup_version";
  // Setup version of the last relay profile /install handed over.
  const RELAY_DL_VER_KEY = "freevpn_relay_dl_ver"; // written by static/install.js
  // Older gateways report no setup_version (or 1): never force anything.
  const FORCED_SETUP_MIN = 2;
  const STORE_LINKS = {
    ios: "https://apps.apple.com/app/id6596777532",
    android: "https://play.google.com/store/apps/details?id=app.hiddify.com",
  };

  // iPadOS reports itself as a Mac, so touch support tells them apart.
  // ios | android | macos | desktop; macOS behaves as a desktop (pairing QR)
  // but can also install the no-app Apple Network Relay profile itself.
  function detectPlatform() {
    const ua = navigator.userAgent || "";
    const plat = navigator.platform || "";
    if (/iPhone|iPad|iPod/i.test(ua) || (plat === "MacIntel" && (navigator.maxTouchPoints || 0) > 1)) {
      return "ios";
    }
    if (/Android/i.test(ua)) return "android";
    if (/^Mac/i.test(plat) || /Macintosh|Mac OS X/i.test(ua)) return "macos";
    return "desktop";
  }

  function isDesktopPlatform(plat) {
    return plat === "desktop" || plat === "macos";
  }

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

  // Per-install secret that our own shortcut URLs carry (?n=...): a link from
  // anywhere else lacks it and has to be confirmed before it changes VPN state.
  function shortcutNonce() {
    let nonce = readStore("freevpn_shortcut_nonce", "");
    if (/^[a-z0-9]{16,}$/.test(nonce)) return nonce;
    const bytes = new Uint8Array(12);
    if (window.crypto && window.crypto.getRandomValues) window.crypto.getRandomValues(bytes);
    else for (let i = 0; i < bytes.length; i++) bytes[i] = Math.floor(Math.random() * 256);
    nonce = Array.from(bytes, (b) => b.toString(36).padStart(2, "0")).join("").slice(0, 24);
    writeStore("freevpn_shortcut_nonce", nonce);
    return nonce;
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
    platform: detectPlatform(),
    // Once any phone has linked, the "link this phone" callout stays away.
    phoneEverLinked: readStore("freevpn_phone_linked", "") === "1",
    desktopShowSteps: false,
    setupStep: 1,
    // Phone Setup is open and locked until this browser finishes the
    // setup version the gateway requires (see maybeForceSetup).
    setupForced: false,
    // Install/Import/Copy/Download tapped while forced: the confirm button
    // turns primary.
    setupActionTaken: false,
    phoneWasLinked: null,
    loaded: false,
    pendingLaunch: null,
    tunnelOrigin: readStore("freevpn_tunnel_origin", ""),
    lastBytesIn: null,
    lastBytesOut: null,
    lastSampleAt: null,
    samples: [],
    wgConfigText: "",
    wgEndpoint: "",
    tunnel: null,
    // /api/relay/config: Apple Network Relay (no-app iPhone / Mac profile).
    relay: null,
    // When this device last downloaded the relay profile (Install tapped).
    relayDownload: { at: 0, timer: null },
    pollTimer: null,
    // This device's own egress check (see static/verify.js). status is
    // idle | checking | ok | error; gatewayIp is the VPN IP it was measured
    // against, so a result from before a rotate never counts as proof.
    verify: { status: "idle", ip: "", gatewayIp: "", checkedAt: 0 },
    verifySeq: 0,
    verifyInflight: null,
    verifyRetryTimer: null,
    verifyTickTimer: null,
    verifyPrevRunning: false,
    protection: { kind: "off", visual: "", verified: false, bypassed: false, source: "" },
    // What put the error banner up (see showError).
    errorSource: "",
    // Consecutive /api/status requests that got no answer (see noteGateway).
    gatewayFailures: 0,
    browserOffline: false,
    // /api/providers and /api/countries both answered at least once.
    catalogLoaded: false,
    providersLoaded: false,
    countriesLoaded: false,
    // Backoff for refetching a catalog part that failed (see loadAllOnce).
    catalogFailures: 0,
    catalogRetryAt: 0,
    // What a connect, rotate or disconnect that ran out of time was after
    // (see runTransition): true = running, false = stopped.
    transitionExpect: null,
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
  // The gateway's own internet exit (provider "home"), when it offers one.
  function homeExit(st) {
    const h = (st || state.status || {}).home_exit;
    return h && h.available && h.country ? h : null;
  }

  function isHomeMode(st) {
    return Boolean(st && st.running && (st.mode === "home" || st.provider === "home"));
  }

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
    return val > 0 ? `${Math.round(val)} ms` : "";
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

  class UnauthorizedError extends Error {}

  // fetch() with an AbortController deadline picked per endpoint. A caller's
  // own signal wins.
  async function apiFetch(path, options, headers) {
    const route = String(path).split("?")[0];
    const ms = API_TIMEOUTS_MS[route] || API_TIMEOUT_MS;
    const ctrl = !options.signal && typeof AbortController === "function" ? new AbortController() : null;
    const timer = ctrl ? setTimeout(() => ctrl.abort(), ms) : null;
    try {
      return await fetch(path, {
        cache: "no-store",
        ...options,
        headers,
        ...(ctrl ? { signal: ctrl.signal } : {}),
      });
    } catch (err) {
      if (ctrl && ctrl.signal.aborted) throw new Error(t("err.timeout"));
      throw err;
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  // apiFetch with the bearer token. A 401 for a request that left before the
  // token changed (a pairing claim or an unlock landed meanwhile) is retried
  // once with the new token instead of asking for one.
  async function authedFetch(path, options) {
    const sent = state.token;
    const headers = { "Content-Type": "application/json" };
    if (sent) headers.Authorization = "Bearer " + sent;
    let res = await apiFetch(path, options, headers);
    if (res.status === 401 && state.token && state.token !== sent) {
      headers.Authorization = "Bearer " + state.token;
      res = await apiFetch(path, options, headers);
    }
    return res;
  }

  async function api(path, options = {}) {
    const res = await authedFetch(path, options);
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

  // File downloads go through fetch so the token rides in the Authorization
  // header. A token in the query string would linger in history and server logs.
  async function downloadFile(path, fallbackName) {
    const headers = {};
    if (state.token) headers.Authorization = "Bearer " + state.token;
    const res = await fetch(path, { cache: "no-store", headers });
    if (res.status === 401) {
      showTokenModal(Boolean(state.token));
      throw new UnauthorizedError("Gateway token required");
    }
    if (!res.ok) {
      let msg = "Request failed: " + res.status;
      try {
        const data = await res.json();
        if (data && data.error) msg = data.error;
      } catch (_) {}
      throw new Error(msg);
    }
    const named = /filename="([^"]+)"/.exec(res.headers.get("Content-Disposition") || "");
    const url = URL.createObjectURL(await res.blob());
    const link = document.createElement("a");
    link.href = url;
    link.download = (named && named[1]) || fallbackName;
    link.hidden = true;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
  }

  // Point a download <a> at a token-free path and fetch it on tap.
  function bindDownload(link, path, fallbackName, onError) {
    link.href = path;
    link.onclick = (e) => {
      e.preventDefault();
      downloadFile(path, fallbackName).then(() => {
        const dlError = $("wgDownloadError");
        if (dlError) dlError.hidden = true;
      }).catch((err) => {
        if (!(err instanceof UnauthorizedError)) (onError || showError)(err.message);
      });
    };
  }

  // For endpoints newer gateways add: resolves to null on 404 (feature absent)
  // so callers can hide that feature; otherwise behaves like api().
  async function apiOptional(path, options = {}) {
    const res = await authedFetch(path, options);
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

  // Android's Back button (and the iOS edge swipe in the Home Screen app)
  // walks browser history. Each open sheet owns one history entry, so Back
  // closes the top sheet instead of leaving FreeVPN; a locked sheet re-arms
  // its entry and stays.
  const sheetHistory = { depth: 0, skipPops: 0, adopt: "" };

  function pushSheetEntry(id) {
    if (sheetHistory.adopt === id && history.state && history.state.freevpnSheet === id) {
      // Back from /install reloaded the page onto this sheet's own entry.
      sheetHistory.adopt = "";
      sheetHistory.depth += 1;
      return;
    }
    try {
      history.pushState({ freevpnSheet: id }, "");
      sheetHistory.depth += 1;
    } catch (_) {}
  }

  function popSheetEntry() {
    if (sheetHistory.depth <= 0) return;
    sheetHistory.depth -= 1;
    sheetHistory.skipPops += 1;
    try { history.back(); } catch (_) { sheetHistory.skipPops -= 1; }
  }

  window.addEventListener("popstate", () => {
    if (sheetHistory.skipPops > 0) {
      sheetHistory.skipPops -= 1;
      return;
    }
    if (sheetHistory.depth <= 0) {
      // An entry whose sheet a reload closed: step over it so Back leaves.
      if (history.state && history.state.freevpnSheet) {
        try { history.back(); } catch (_) {}
      }
      return;
    }
    sheetHistory.depth -= 1;
    const top = topSheet();
    if (!top) return;
    if (top.locked) pushSheetEntry(top.id);
    else closeSheet(top.id, { fromHistory: true });
  });

  // Only the top sheet takes taps, focus and screen-reader swipes: the page
  // and any sheet under it are inert while it is open.
  function syncSheetLayers() {
    const open = Array.from(document.querySelectorAll(".modal-backdrop:not([hidden])"));
    const top = topSheet();
    const app = document.querySelector(".app");
    if (app) app.toggleAttribute("inert", open.length > 0);
    open.forEach((el) => el.toggleAttribute("inert", Boolean(top) && el.id !== top.id));
    document.querySelectorAll(".modal-backdrop[hidden][inert]").forEach((el) => el.removeAttribute("inert"));
  }

  function openSheet(id, { focus = null, locked = false } = {}) {
    const el = $(id);
    if (!el) return;
    const idx = sheetStack.findIndex((s) => s.id === id);
    const wasOpen = idx >= 0 && !el.hidden;
    const prev = idx >= 0 ? sheetStack.splice(idx, 1)[0] : null;
    sheetStack.push({ id, locked, returnTo: wasOpen && prev ? prev.returnTo : document.activeElement });
    el.hidden = false;
    if (!wasOpen) pushSheetEntry(id);
    document.body.classList.add("sheet-open");
    syncSheetLayers();
    const target = (focus && $(focus)) ||
      el.querySelector("[data-autofocus]") ||
      el.querySelector(".close-x:not([hidden]), button:not([hidden]), input, select, a[href]");
    if (target) setTimeout(() => target.focus({ preventScroll: true }), 30);
    document.dispatchEvent(new CustomEvent("freevpn:sheetopen", { detail: { id } }));
  }

  function closeSheet(id, { fromHistory = false } = {}) {
    const entry = id ? sheetStack.find((s) => s.id === id) : sheetStack[sheetStack.length - 1];
    const el = $(id || (entry && entry.id));
    const wasOpen = Boolean(el && !el.hidden);
    if (el) el.hidden = true;
    if (wasOpen && !fromHistory) popSheetEntry();
    if (entry) sheetStack.splice(sheetStack.indexOf(entry), 1);
    if (!document.querySelector(".modal-backdrop:not([hidden])")) {
      document.body.classList.remove("sheet-open");
    }
    syncSheetLayers();
    // Focus returns after the layers update: an inert opener cannot take it.
    if (entry && entry.returnTo && document.contains(entry.returnTo)) {
      try { entry.returnTo.focus({ preventScroll: true }); } catch (_) {}
    }
    if (el) document.dispatchEvent(new CustomEvent("freevpn:sheetclose", { detail: { id: el.id } }));
  }

  // Tab and Shift+Tab wrap inside the top sheet (browsers without `inert`
  // would otherwise walk into the page behind it).
  document.addEventListener("keydown", (e) => {
    if (e.key !== "Tab" || e.defaultPrevented) return;
    const top = topSheet();
    const el = top && $(top.id);
    if (!el) return;
    const items = Array.from(el.querySelectorAll(
      "a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea, summary, [tabindex]:not([tabindex='-1'])"
    )).filter((n) => {
      if (!n.getClientRects().length || n.closest("[hidden], [inert]")) return false;
      // A closed <details> keeps its body laid out; only its summary counts.
      const from = n.tagName === "SUMMARY" && n.parentElement ? n.parentElement.parentElement : n;
      return !(from && from.closest("details:not([open])"));
    });
    if (!items.length) return;
    const first = items[0];
    const last = items[items.length - 1];
    const inside = el.contains(document.activeElement);
    if (!inside || (e.shiftKey && document.activeElement === first) || (!e.shiftKey && document.activeElement === last)) {
      e.preventDefault();
      (e.shiftKey ? last : first).focus();
    }
  });

  // Esc target: the newest open sheet that the user may dismiss. The token
  // dialog sits above everything while it is open.
  function topSheet() {
    if (!$("tokenModal").hidden) {
      return sheetStack.find((s) => s.id === "tokenModal") || { id: "tokenModal", locked: true };
    }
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

  // source: "status" (st.error, cleared by the next good status), "network"
  // (cleared once the gateway answers again), "catalog" (providers or
  // countries failed, cleared once both load), "transition" (a connect or
  // disconnect ran out of time, cleared once it ends as asked) or "action"
  // (stays until the next action or a tap on ✕).
  function showError(msg, source = "action") {
    const clean = (msg || "").trim();
    state.errorSource = clean ? source : "";
    if (!clean) {
      $("errorText").textContent = "";
      $("errorBanner").hidden = true;
      return;
    }
    const changed = $("errorBanner").hidden || $("errorText").textContent !== clean;
    $("errorText").textContent = clean;
    $("errorBanner").hidden = false;
    // An open sheet makes the page, banner included, inert: screen readers
    // would never hear it, so say it through the live region instead.
    if (changed && topSheet()) announce(clean);
  }

  // -- gateway reachability ---------------------------------------------------
  // navigator.onLine says nothing about the gateway: a phone on 5G whose home
  // gateway went down still looks online. Two failed status polls in a row
  // put the banner up; the next answer takes it down.
  const GATEWAY_DOWN_AFTER = 2;
  // A connect or disconnect switches routes, which can drop a request or
  // two: only failures past this many count toward the banner (waitForTransition).
  const TRANSITION_DROPS_OK = 3;

  function gatewayDown() {
    return state.gatewayFailures >= GATEWAY_DOWN_AFTER;
  }

  function renderNetBanner() {
    const offline = state.browserOffline;
    const down = !offline && gatewayDown();
    const text = t(offline ? "net.offline" : "net.unreachable");
    const appeared = (offline || down) && $("offlineBanner").hidden;
    $("offlineBanner").hidden = !(offline || down);
    $("offlineText").textContent = text;
    document.body.classList.toggle("is-offline", offline || down);
    // Inert behind an open sheet, like the error banner (see showError).
    if (appeared && topSheet()) announce(text);
  }

  function noteGateway(ok) {
    const wasDown = gatewayDown();
    state.gatewayFailures = ok ? 0 : state.gatewayFailures + 1;
    if (ok && state.errorSource === "network") showError("");
    if (wasDown !== gatewayDown()) {
      renderNetBanner();
      if (wasDown) announce(t("net.online"));
    }
  }

  function setBrowserOffline(offline) {
    state.browserOffline = Boolean(offline);
    renderNetBanner();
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

  // -- this device's egress IP ---------------------------------------------
  // The PWA host bypasses the phone tunnel, so /api/status cannot tell whether
  // this device exits through the VPN. Public echo sites do go through the
  // tunnel, so ask one and compare with the gateway's VPN IP.

  const V = window.FreeVPNVerify || null;
  // City / area labels (static/places.js); plain fallbacks keep the UI working without it.
  const P = window.FreeVPNPlaces || {
    formatPlace: (...parts) => parts.filter(Boolean).join(", "),
    serverPlace: (row) => (row && (row.location || row.city)) || "",
    statusPlace: (st) => ({ text: (st && st.running && st.city) || "", source: st && st.running && st.city ? "egress" : "" }),
    citiesSummary: (cities) => (Array.isArray(cities) ? cities.slice(0, 3).join(", ") : ""),
  };
  const VERIFY_TIMEOUT_MS = 4000;
  const VERIFY_REFRESH_MS = 22000; // background re-check while running and visible
  const VERIFY_ERROR_RETRY_MS = 8000;
  const VERIFY_SETUP_MS = 3500; // Phone Setup open and this device not verified yet
  const VERIFY_RETURN_MIN_MS = 3000; // focus / visibility / online
  const VERIFY_SETTLE_RETRY_MS = 2500;

  async function fetchEgressIp() {
    for (const ep of V.ENDPOINTS) {
      const ctrl = typeof AbortController === "function" ? new AbortController() : null;
      const timer = setTimeout(() => { if (ctrl) ctrl.abort(); }, VERIFY_TIMEOUT_MS);
      try {
        const res = await fetch(ep.url, {
          cache: "no-store",
          credentials: "omit",
          referrerPolicy: "no-referrer",
          signal: ctrl ? ctrl.signal : undefined,
        });
        if (res.ok) {
          const ip = V.parseEchoBody(ep.kind, await res.text());
          if (ip) return ip;
        }
      } catch (_) {
        // Timed out, blocked, or offline: try the next endpoint.
      } finally {
        clearTimeout(timer);
      }
    }
    return "";
  }

  function clearVerify() {
    state.verifySeq += 1;
    state.verifyInflight = null;
    clearTimeout(state.verifyRetryTimer);
    clearTimeout(state.verifyTickTimer);
    state.verifyRetryTimer = null;
    state.verify = { status: "idle", ip: "", gatewayIp: "", checkedAt: 0 };
  }

  // force: start a new check even if one is in flight (the older answer is
  // dropped by the sequence id). settle: retries allowed while the tunnel is
  // still switching after connect/rotate; a mismatch or failure is only shown
  // once they run out.
  function verifyDeviceIp({ force = false, settle = 0, reset = false } = {}) {
    if (!V || !state.status.running) return Promise.resolve(state.verify);
    if (state.verifyInflight && !force) return state.verifyInflight;
    clearTimeout(state.verifyRetryTimer);
    state.verifyRetryTimer = null;
    const seq = ++state.verifySeq;
    const startGatewayIp = V.normalizeIp(state.status.ip);
    if (reset || state.verify.status === "idle") {
      state.verify = { status: "checking", ip: "", gatewayIp: "", checkedAt: 0 };
    }
    const run = (async () => {
      const ip = await fetchEgressIp();
      if (seq !== state.verifySeq) return state.verify; // stale or cleared
      state.verifyInflight = null;
      const currentIp = V.normalizeIp(state.status.ip);
      const matched = Boolean(ip && currentIp && ip === currentIp);
      if (!matched && settle > 0 && state.status.running) {
        state.verifyRetryTimer = setTimeout(() => {
          state.verifyRetryTimer = null;
          verifyDeviceIp({ force: true, settle: settle - 1 });
        }, VERIFY_SETTLE_RETRY_MS);
        renderStatus();
        return state.verify;
      }
      state.verify = ip
        ? { status: "ok", ip, gatewayIp: matched ? currentIp : startGatewayIp, checkedAt: Date.now() }
        : { status: "error", ip: "", gatewayIp: startGatewayIp, checkedAt: Date.now() };
      renderStatus();
      return state.verify;
    })();
    state.verifyInflight = run;
    renderStatus();
    return run;
  }

  // Called after every render: starts the checks the status calls for and
  // arms a timer for the next periodic one.
  function maybeAutoVerify() {
    const st = state.status;
    const running = Boolean(st.running);
    const busy = Boolean(state.action || st.connecting || st.disconnecting);
    const wasRunning = state.verifyPrevRunning;
    state.verifyPrevRunning = running;
    clearTimeout(state.verifyTickTimer);
    if (!running) {
      // Never keep a verified result around once the VPN is off.
      if (state.verify.status !== "idle" || state.verifyInflight || state.verifyRetryTimer) clearVerify();
      return;
    }
    if (!V || busy || document.hidden) return;
    if (state.verifyInflight || state.verifyRetryTimer) return;
    // The status request itself came from the VPN IP: already proven, so
    // only manual re-checks hit the echo services.
    if (st.client_protected === true) return;
    const v = state.verify;
    const gatewayIp = V.normalizeIp(st.ip);
    if (!wasRunning || v.status === "idle" || v.status === "checking") {
      verifyDeviceIp({ settle: 1 });
      return;
    }
    if (gatewayIp && v.gatewayIp !== gatewayIp && v.ip !== gatewayIp) {
      verifyDeviceIp({ settle: 1 }); // new VPN IP (country switch, rotate)
      return;
    }
    const setupOpen = !$("setupModal").hidden;
    let interval = v.status === "error" ? VERIFY_ERROR_RETRY_MS : VERIFY_REFRESH_MS;
    if (setupOpen && !state.protection.verified) interval = VERIFY_SETUP_MS;
    const age = Date.now() - (v.checkedAt || 0);
    if (age >= interval) {
      verifyDeviceIp();
      return;
    }
    state.verifyTickTimer = setTimeout(maybeAutoVerify, Math.max(500, interval - age));
  }

  // Back in the app: the VPN app may have been switched off meanwhile.
  function verifyOnReturn() {
    if (document.hidden || !state.status.running || state.action) return;
    if (Date.now() - (state.verify.checkedAt || 0) < VERIFY_RETURN_MIN_MS) return;
    verifyDeviceIp({ force: true });
  }

  function currentCountry() {
    const st = state.status;
    const code = (st.running && st.country) ? st.country : state.selectedCountry;
    const countryObj = state.countries.find((c) => c.code === code);
    return { code, name: (st.running && st.country_name) || (countryObj && countryObj.name) || code };
  }

  // "Seattle, Washington" under the country name: the verified exit once
  // connected, the relay being dialed while connecting, and the country's
  // known cities before connecting.
  function renderActiveLocation(place, { running, isConnecting, isDisconnecting, countryObj }) {
    const el = $("activeLocation");
    let text = "";
    let title = "";
    let kind = "";
    if (isDisconnecting) {
      text = "";
    } else if (place.text) {
      text = place.text;
      kind = place.source === "egress" ? "exit" : "relay";
      title = place.source === "egress"
        ? t("place.exitIn", { place: place.text })
        : t("place.relayIn", { place: place.text });
    } else if (!running && !isConnecting && countryObj) {
      const cities = P.citiesSummary(countryObj.cities, 3);
      if (cities) {
        text = cities;
        kind = "cities";
        title = t("place.cities", { cities: (countryObj.cities || []).join(", ") });
      }
    }
    el.hidden = !text;
    el.className = "hero-location" + (kind ? " " + kind : "");
    $("activeLocationText").textContent = text;
    // The verified exit needs no tag; only a relay-only place is marked.
    $("activeLocationTag").textContent = kind === "relay" ? t("place.relay") : "";
    el.title = title;
  }

  function renderStatus() {
    const st = state.status;
    const running = Boolean(st.running);
    const isDisconnecting = state.action === "disconnecting" || Boolean(st.disconnecting);
    const isConnecting =
      !isDisconnecting &&
      (state.action === "connecting" || state.action === "rotating" || Boolean(st.connecting));
    const busy = isConnecting || isDisconnecting;
    // Green only on proof that this device exits via the VPN IP: the status
    // request came from it, or the browser's own egress check matched it.
    const protection = V
      ? V.classify({ running, busy, clientProtected: st.client_protected, gatewayIp: st.ip, verify: state.verify })
      : { kind: busy ? "busy" : running ? "verifying" : "off", visual: busy || running ? "busy" : "",
          verified: false, bypassed: false, source: "" };
    state.protection = protection;
    const deviceVerified = protection.verified;
    const deviceBypassed = protection.bypassed;
    const checkFailed = protection.kind === "failed";
    const verifying = protection.kind === "verifying";

    if (running && st.country && state.selectedCountry !== st.country) {
      state.selectedCountry = st.country;
      writeStore("freevpn_country", st.country);
    }
    const code = (running && st.country) ? st.country : state.selectedCountry;
    const countryObj = state.countries.find((c) => c.code === code);
    const countryName = (running && st.country_name) || (countryObj && countryObj.name) || code;
    // Where the tunnel exits (verified) or which relay city it is dialing.
    const place = P.statusPlace({ ...st, connecting: isConnecting || Boolean(st.connecting) });
    const placeCountry = place.text ? P.formatPlace(place.text, countryName) : countryName;

    const visualState = protection.visual;
    const rotating = state.action === "rotating";
    $("brandIcon").className = "brand-icon " + visualState;
    $("statusPill").className = "status-pill " + visualState;
    const statusLabel = isDisconnecting
      ? t("status.disconnecting")
      : rotating
        ? t("status.switching")
        : isConnecting
        ? t("status.connecting")
        : deviceBypassed
          ? t("status.notOnVpn")
          : checkFailed
            ? t("status.checkFailed")
            : verifying
              ? t("status.verifying")
              : deviceVerified
                ? t("status.protected")
                : t("status.unprotected");
    $("statusText").textContent = statusLabel;
    // Announce state changes once (not on every 2.5 s poll).
    const spoken = deviceVerified ? t("hero.connectedTo", { country: placeCountry }) : statusLabel;
    if (spoken !== state.lastAnnounced) {
      if (state.lastAnnounced) announce(spoken);
      state.lastAnnounced = spoken;
    }

    // Hero, as in the Mac app's HeroConnectionCard: the ring, border and title
    // follow one state; the words say it plainly.
    $("heroCard").dataset.state = visualState || "off";
    $("heroTitle").textContent = statusLabel;
    const ksOn = st.killswitch !== false;
    $("heroBadge").hidden = !(running && !busy && ksOn);
    $("heroDetail").hidden = !(running || busy);
    $("heroIdle").hidden = running || busy;

    // One full-width action: green Connect when off, the quiet Disconnect when on.
    const power = $("powerBtn");
    power.className = "power-btn" + (running || busy ? " quiet" : "") + (visualState ? " " + visualState : "");
    power.disabled = busy;
    power.setAttribute("aria-pressed", running ? "true" : "false");
    const connectLabel = t("list.connectTo", { country: countryName });
    power.setAttribute("aria-label", running ? t("hero.disconnect") : busy ? statusLabel : connectLabel);
    power.title = (running ? t("hero.disconnect") : connectLabel) + " (c)";
    // An <svg> has no .hidden property; the attribute is what [hidden] matches.
    power.querySelector(".power-icon").toggleAttribute("hidden", busy);
    $("powerSpinner").hidden = !busy;
    $("powerLabel").textContent = isDisconnecting
      ? t("power.disconnecting")
      : rotating
        ? t("status.switching")
        : isConnecting
          ? t("power.connecting")
          : running
            ? t("hero.disconnect")
            : t("list.connectTo", { country: `${flagOf(code)} ${countryName}` });
    $("powerLabel").className = "power-label";

    $("activeFlag").textContent = flagOf(code);
    $("activeCountry").textContent = countryName;
    renderActiveLocation(place, { running, isConnecting, isDisconnecting, countryObj });
    // Like the Mac's "Seattle, Washington · VPNGate": once the city is known
    // the flag carries the country, so the name steps aside.
    const hasPlace = !$("activeLocation").hidden;
    $("heroDetail").classList.toggle("has-place", hasPlace);
    $("heroDetail").title = hasPlace ? P.formatPlace(place.text, countryName) : "";
    const autoMode = running ? isAutoMode(st) : state.selectedProvider === "all";
    const activeName = st.provider_name || providerLabel(st.provider);
    const badge = $("activeProvider");
    // Connected: the provider in use. Idle: what a tap would use (Auto or a pin).
    badge.textContent = running ? activeName : (autoMode ? providerLabel("all") : providerLabel(state.selectedProvider));
    const canSwitchToAuto = running && !busy && !autoMode;
    // Idle, the provider label opens the provider filter in the list below.
    const canPick = !running && !busy;
    badge.className = "provider-badge" + (autoMode ? " auto" : " pinned") + (canSwitchToAuto ? " switchable" : "");
    badge.disabled = !(canSwitchToAuto || canPick);
    badge.title = canSwitchToAuto
      ? `Pinned to ${activeName}. Tap to switch back to Auto (fastest provider).`
      : canPick
        ? "Choose a provider"
        : autoMode
          ? "Auto routing: the lowest-latency provider is picked for each country"
          : "";
    $("rotateBtn").title = running && !autoMode
      ? `Rotate to another ${activeName} server`
      : "Rotate to the next fastest provider";
    const homeMode = isHomeMode(st);

    if (isDisconnecting) {
      $("activeSubtitle").textContent = st.status_detail || t("hero.stopping");
    } else if (isConnecting && st.status_detail) {
      $("activeSubtitle").textContent = st.status_detail;
    } else if (isConnecting) {
      // The title and the flag line already say where; only a relay-city
      // line would add anything, and renderActiveLocation shows that.
      $("activeSubtitle").textContent = "";
    } else if (running) {
      // The city / area line covers a known exit; otherwise name the relay.
      $("activeSubtitle").textContent = place.text ? "" : ([st.city, st.hostname].filter(Boolean).join(" · ") || st.server || t("hero.connected"));
    } else {
      // Idle: the known-cities line and "Ready to connect" below say enough.
      $("activeSubtitle").textContent = "";
    }
    $("activeSubtitle").title = running ? [st.hostname, st.server].filter(Boolean).join(" · ") : "";

    // One meta line: the VPN IP (tap to copy), provider, and a compact proof
    // badge. The label only appears when the IP shown is this device's own.
    const ipEl = $("ipValue");
    const onPhone = !isDesktopPlatform(state.platform);
    $("ipLabel").hidden = !deviceBypassed;
    if (isDisconnecting) {
      $("ipLabel").textContent = t("hero.status");
      ipEl.textContent = t("status.disconnecting");
      ipEl.className = "ip-value";
    } else if (isConnecting) {
      $("ipLabel").textContent = t("hero.status");
      ipEl.textContent = t("status.connecting");
      ipEl.className = "ip-value";
    } else if (deviceVerified) {
      $("ipLabel").textContent = t("hero.verifiedIp");
      ipEl.textContent = st.ip || st.client_ip || state.verify.ip;
      ipEl.className = "ip-value mono verified";
    } else if (deviceBypassed) {
      $("ipLabel").textContent = onPhone ? t("hero.thisPhone") : t("hero.thisDevice");
      ipEl.textContent = state.verify.ip;
      ipEl.className = "ip-value mono warn";
    } else if (checkFailed) {
      $("ipLabel").textContent = t("hero.status");
      ipEl.textContent = st.ip || t("status.checkFailed");
      ipEl.className = "ip-value" + (st.ip ? " mono" : " error");
    } else {
      $("ipLabel").textContent = t("hero.status");
      ipEl.textContent = running ? (st.ip || t("hero.verifying")) : t("hero.ready");
      ipEl.className = "ip-value" + (running && st.ip ? " mono" : "");
    }
    $("copyIpBtn").hidden = !(deviceVerified && st.ip);
    ipEl.title = deviceVerified && st.ip ? t("hero.verifiedIp") + " · " + t("btn.copy") : "";

    // Proof badge on the meta line: "Verified" when fine; the full sentence
    // sits in its tooltip. Problems get the notice below instead.
    const verifyRow = $("verifyRow");
    verifyRow.hidden = !running || busy || deviceBypassed || checkFailed;
    if (!verifyRow.hidden) {
      const ago = V ? V.agoParts(state.verify.checkedAt, Date.now()) : { key: "verify.justNow", vars: {} };
      const agoText = t(ago.key, ago.vars);
      let text = t("verify.checking");
      if (deviceVerified) {
        text = protection.source === "server" && state.verify.status !== "ok"
          ? t("verify.server", { country: countryName })
          : t("verify.ok", { country: countryName, ago: agoText });
      } else if (deviceBypassed) {
        text = t("verify.mismatch", { ago: agoText });
      } else if (checkFailed) {
        text = t("verify.failed", { ago: agoText });
      }
      const checking = Boolean(state.verifyInflight || state.verifyRetryTimer);
      $("verifyText").textContent = deviceVerified && !checking ? t("hero.verified") : t("hero.checking");
      verifyRow.className = "verify-row " + (checking && deviceVerified ? "verifying" : protection.kind);
      $("verifyBadge").textContent = deviceVerified && !checking ? "✓" : "";
      const when = state.verify.checkedAt
        ? " · " + t("verify.checkedAt", { time: new Date(state.verify.checkedAt).toLocaleTimeString() })
        : "";
      $("verifyBtn").title = text + when + " · " + t("hero.recheck");
      $("verifyBtn").setAttribute("aria-label", text + ". " + t("hero.recheck"));
      $("verifyBtn").disabled = checking || !V;
    }

    const noticeEl = $("deviceNotice");
    // VPN off while a phone still sends traffic through the gateway (Apple
    // Network Relay profile or a Quick Tunnel app left on): it now goes out
    // directly, and only the phone can stop that. phone_direct_active ignores
    // the tunnels Disconnect itself closed and clears ~15 s after the phone
    // stops; older gateways only report tunnel_connected.
    const phoneDirect = st.phone_direct_active !== undefined
      ? Boolean(st.phone_direct_active)
      : Boolean(st.tunnel_connected);
    const gatewayDirect = !running && !busy && phoneDirect;
    // A phone that still connects with a pre-v2 relay profile: send it back
    // through Phone Setup (not while setup is already forced open).
    const relayOutdated = !state.setupForced && Boolean(st.relay_profile_outdated) &&
      (state.platform === "ios" || state.platform === "macos");
    $("noticeRecheckBtn").hidden = (gatewayDirect || relayOutdated) && !deviceBypassed && !checkFailed;
    if (deviceBypassed) {
      // An iPhone on the relay profile has no Hiddify to turn on.
      const bypassKey = !onPhone ? "notice.bypassedDevice"
        : relayPrimary() ? "notice.bypassedPhoneRelay" : "notice.bypassedPhone";
      $("deviceNoticeText").textContent = t(bypassKey, {
        device: state.verify.ip,
        country: countryName,
        vpn: st.ip,
      });
      noticeEl.className = "device-notice warn";
      $("noticeSetupBtn").hidden = false;
      $("noticeRotateBtn").hidden = true;
      noticeEl.hidden = false;
    } else if (checkFailed) {
      $("deviceNoticeText").textContent = t("notice.failed");
      noticeEl.className = "device-notice error";
      $("noticeSetupBtn").hidden = true;
      // The Home Server exit has no other server to rotate to.
      $("noticeRotateBtn").hidden = homeMode;
      noticeEl.hidden = false;
    } else if (relayOutdated) {
      $("deviceNoticeText").textContent = t("notice.relayOutdated");
      noticeEl.className = "device-notice warn";
      $("noticeSetupBtn").hidden = false;
      $("noticeRotateBtn").hidden = true;
      noticeEl.hidden = false;
    } else if (gatewayDirect) {
      // The relay profile exists only on iPhone, iPad and Mac: an Android
      // phone on a relay-enabled gateway is in a VPN app.
      const viaRelay = Boolean(st.relay_enabled) && state.platform !== "android";
      $("deviceNoticeText").textContent = t(viaRelay ? "notice.gatewayDirectRelay" : "notice.gatewayDirectApp");
      noticeEl.className = "device-notice";
      // Phone Setup reinstalls the profile when iOS reports "Unknown server error".
      $("noticeSetupBtn").hidden = false;
      $("noticeRotateBtn").hidden = true;
      noticeEl.hidden = false;
    } else {
      noticeEl.hidden = true;
    }
    $("noticeRecheckBtn").disabled = Boolean(state.verifyInflight || state.verifyRetryTimer);
    $("rotateBtn").hidden = !running || busy || homeMode;
    // Hidden mid-switch too: those numbers belong to the old tunnel.
    $("heroStats").hidden = !running || busy;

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
        $("heroDown").textContent = fmtRate(down);
        $("heroUp").textContent = fmtRate(up);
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
      $("heroDown").textContent = "0 B/s";
      $("heroUp").textContent = "0 B/s";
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
    const linked = phoneLinked(st);
    const pillText = tunnelOn
      ? t("tele.tunnelOn")
      : wgConnected
        ? t("tele.wgOn")
        : tsRunning
          ? t("tele.tsOn")
          : t("tele.phoneNone");
    $("wgPill").textContent = pillText;
    $("wgPill").className = "pill" + (linked ? " ok" : "");

    if (linked && !state.phoneEverLinked) {
      state.phoneEverLinked = true;
      writeStore("freevpn_phone_linked", "1");
    }
    // One setup affordance: highlighted until a phone links, then a quiet badge.
    // "Linked" only once this device is proven to exit via the VPN; a gateway
    // tunnel that some other device opened does not count.
    const setupBtn = $("setupBtn");
    if (deviceVerified) {
      setupBtn.textContent = t("top.phoneLinked");
      setupBtn.className = "icon-btn setup-pill linked";
    } else if (deviceBypassed || checkFailed) {
      setupBtn.textContent = t("top.setupPhone");
      setupBtn.className = "icon-btn setup-pill accent attention";
    } else if (linked || state.phoneEverLinked) {
      setupBtn.textContent = t("top.phone");
      setupBtn.className = "icon-btn setup-pill";
    } else {
      setupBtn.textContent = t("top.setupPhone");
      setupBtn.className = "icon-btn setup-pill accent";
    }
    $("phoneCallout").hidden = linked || deviceVerified || state.phoneEverLinked || deviceBypassed ||
      checkFailed || isDesktopPlatform(state.platform);

    const rateText = running && state.samples.length
      ? `↓ ${$("downRate").textContent}` + (st.ping_ms ? ` · ${Math.round(st.ping_ms)} ms` : "")
      : "";
    $("detailsSub").textContent = rateText;

    const wgBanner = $("wgLiveBanner");
    wgBanner.textContent = wgConnected ? "WireGuard connected!" : "Waiting for WireGuard handshake...";
    wgBanner.className = "wg-live-banner" + (wgConnected ? " connected" : "");
    renderTunnelBanner();
    renderSetupProgress();

    // A running tunnel clears the gateway's own error, never one an action
    // just reported (e.g. Disconnect that got no answer). "Taking longer than
    // expected" goes once the gateway settles the way that action asked.
    const settledAsAsked = state.errorSource === "transition" && !state.action &&
      !st.connecting && !st.disconnecting && running === state.transitionExpect;
    if (st.error) {
      showError(st.error, "status");
    } else if ((running && state.errorSource === "status") || settledAsAsked) {
      showError("");
    }
    renderQuickPills();
    maybeAutoVerify();
  }

  // Quick Tunnel and WireGuard phones reach this page outside the tunnel, so
  // the gateway reports them separately from the request IP.
  function phoneLinked(st) {
    return Boolean(st.phone_tunnel_active || st.tunnel_connected || st.wg_peer_connected);
  }

  function renderProviders() {
    const container = $("providerPills");
    const total = state.providers.reduce((sum, p) => sum + (p.server_count || 0), 0);
    const items = [
      { id: "all", label: t("prov.all"), count: total },
      ...state.providers.map((p) => ({ id: p.id, label: p.name, count: p.server_count || 0 })),
    ];
    const current = items.find((i) => i.id === state.selectedProvider);
    const filtered = state.selectedProvider !== "all";
    $("providerFilterValue").textContent = filtered
      ? (current ? current.label : providerLabel(state.selectedProvider))
      : t("prov.all");
    // "Provider: Any" shows a bolt; a chosen provider shows its tint dot.
    const filterCls = String(state.selectedProvider).replace(/[^a-z0-9-]/gi, "");
    $("providerFilter").className = "filter-chip provider-filter" + (filtered ? " active " + filterCls : "");
    container.innerHTML = "";
    items.forEach((item) => {
      const btn = document.createElement("button");
      btn.type = "button";
      const cls = String(item.id).replace(/[^a-z0-9-]/gi, "");
      btn.className = `prov-pill ${cls}` + (item.id === "all" ? " auto" : "") + (state.selectedProvider === item.id ? " active" : "");
      btn.setAttribute("aria-pressed", state.selectedProvider === item.id ? "true" : "false");
      btn.innerHTML = `<span class="prov-name">${escapeHtml(item.label)}</span>` +
        (item.count ? `<span class="prov-count">${escapeHtml(item.count)}</span>` : "");
      btn.title = item.id === "all"
        ? "Auto: connect to the lowest-latency provider in each country"
        : `Only use ${item.label}`;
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
        (c.cities || []).some((city) => String(city).toLowerCase().includes(q)) ||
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
    head.innerHTML = '<span class="chooser-title">Provider</span>';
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
    // Rows follow the Mac's DetailRow: icon, title over subtitle, latency, check.
    const fastestLine = fastest
      ? `Fastest now: ${escapeHtml(fastest.id === "home" ? "Direct" : (fastest.name || providerLabel(fastest.id)))}`
      : "Picks the lowest latency";
    const fastestPing = fastest && fastest.best_ping_ms
      ? `<span class="ping-text ${pingClass(fastest.best_ping_ms)}">${escapeHtml(fmtPing(fastest.best_ping_ms))}</span>`
      : "";
    auto.innerHTML = `
      <span class="route-dot" aria-hidden="true"></span>
      <span class="route-main"><span class="route-label">Any provider</span><span class="route-sub">${fastestLine}</span></span>
      ${fastestPing}
      <span class="route-check" aria-hidden="true"></span>
    `;
    auto.title = `Connect to ${c.name} using the fastest provider`;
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
        ? '<span class="ping-text ping-down">Down</span>'
        : d.best_ping_ms
          ? `<span class="ping-text ${pingClass(d.best_ping_ms)}">${escapeHtml(fmtPing(d.best_ping_ms))}</span>`
          : d.id === "home" ? '<span class="ping-text ping-good">Direct</span>' : '<span class="ping-text">--</span>';
      const count = d.servers ? (d.servers === 1 ? "1 server" : `${d.servers} servers`) : "";
      const provCities = P.citiesSummary(d.cities, 2);
      const sub = [count, provCities].filter(Boolean).join(" · ");
      chip.innerHTML = `
        <span class="route-dot" aria-hidden="true"></span>
        <span class="route-main"><span class="route-label">${escapeHtml(d.name || providerLabel(d.id))}</span>${sub ? `<span class="route-sub">${escapeHtml(sub)}</span>` : ""}</span>
        ${ping}
        <span class="route-check" aria-hidden="true"></span>
      `;
      if (idx === 0 && d.best_ping_ms) chip.classList.add("fastest");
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

    // Row states, as on the Mac: live here (emerald), on its way here (amber),
    // or, while disconnected, the country Connect will use (quiet fill).
    const st = state.status;
    const stRunning = Boolean(st.running);
    const disconnecting = state.action === "disconnecting" || Boolean(st.disconnecting);
    const connectingNow = !disconnecting &&
      (state.action === "connecting" || state.action === "rotating" || Boolean(st.connecting));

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
      const group = document.createElement("div");
      group.className = "country-group";
      list.appendChild(group);

      items.forEach((c) => {
        const row = document.createElement("div");
        const isSel = c.code === (stRunning ? st.country : state.selectedCountry);
        const liveHere = stRunning && st.country === c.code;
        const goingHere = connectingNow && (state.action === "rotating" ? liveHere : state.selectedCountry === c.code);
        const leavingHere = liveHere && (disconnecting || (connectingNow && !goingHere));
        const rowState = goingHere || (liveHere && disconnecting)
          ? "incoming"
          : liveHere && !leavingHere
            ? "connected"
            : !stRunning && !connectingNow && !disconnecting && isSel
              ? "target"
              : "";
        row.className = "country-row" + (isSel ? " selected" : "") + (rowState ? " " + rowState : "");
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
        const cityText = (c.cities || []).length ? ` (${(c.cities || []).slice(0, 3).join(", ")})` : "";
        row.setAttribute("aria-label", t("list.connectTo", { country: c.name }) + cityText + pingText);
        if (isSel) row.setAttribute("aria-current", "true");

        // Line 2 names the fastest provider and how many others there are;
        // the full list lives in the expanded drawer.
        const details = countryProviderDetails(c);
        const fastestId = c.best_provider || (details[0] && details[0].id) || null;
        const lead = details.find((d) => d.id === fastestId) || details[0];
        const provNames = details.map((d) => d.name || providerLabel(d.id));
        const leadName = lead ? (lead.id === "home" ? "Direct" : (lead.name || providerLabel(lead.id))) : "";
        const provSummary = leadName + (details.length > 1 ? ` +${details.length - 1}` : "");
        const ping = c.is_home
          ? `<span class="mini-tag home" title="Direct exit through the home server">Home</span>`
          : c.best_ping_ms
            ? `<span class="country-ping ${pingClass(c.best_ping_ms)}" title="${c.latency_measured ? "Measured from the gateway" : "Reported by the provider"}">${escapeHtml(fmtPing(c.best_ping_ms))}</span>`
            : "";

        const citiesText = P.citiesSummary(c.cities, 2);
        const cities = citiesText
          ? `<span class="country-cities" title="${escapeHtml(t("place.cities", { cities: (c.cities || []).join(", ") }))}">${escapeHtml(citiesText)}</span>`
          : "";
        const provs = provSummary
          ? `<span class="country-provs" title="${escapeHtml(provNames.join(", ") + " · " + c.servers)}">${escapeHtml(provSummary)}</span>`
          : "";
        // A live or incoming row says so on its city line, with a glyph.
        const statusLine = rowState === "connected"
          ? `<span class="row-glyph check" aria-hidden="true"></span>${escapeHtml(t("hero.connected"))}`
          : rowState === "incoming"
            ? `<span class="row-glyph spin" aria-hidden="true"></span>${escapeHtml(
              disconnecting ? t("status.disconnecting") : state.action === "rotating" ? t("status.switching") : t("status.connecting"))}`
            : "";
        row.innerHTML = `
          <span class="flag">${flagOf(c.code)}</span>
          <div class="country-main">
            <div class="country-title">${escapeHtml(c.name)}</div>
            <div class="country-sub">${statusLine || cities + provs}</div>
          </div>
          ${ping}
        `;

        const isFav = state.favorites.has(c.code);
        const star = document.createElement("button");
        star.type = "button";
        star.className = "star-btn" + (isFav ? " fav" : "");
        star.innerHTML = `<svg viewBox="0 0 24 24" width="16" height="16" fill="${isFav ? "currentColor" : "none"}" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" aria-hidden="true"><polygon points="12 3 14.8 8.8 21 9.6 16.5 14 17.6 20.3 12 17.3 6.4 20.3 7.5 14 3 9.6 9.2 8.8"/></svg>`;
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
        exp.innerHTML = '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="9 6 15 12 9 18"/></svg>';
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
        if (expanded) row.classList.add("expanded");
        group.appendChild(row);

        if (state.expandedCountry === c.code) {
          const drawer = document.createElement("div");
          drawer.className = "server-drawer";
          renderProviderChooser(c, drawer);

          const label = document.createElement("div");
          label.className = "chooser-title servers-title";
          label.textContent = "Servers";
          label.title = "Lowest latency first";
          drawer.appendChild(label);

          const servers = state.serversByCountry[c.code];
          if (!servers) {
            drawer.insertAdjacentHTML("beforeend", '<div class="server-meta">Measuring latency...</div>');
          } else if (!servers.length) {
            drawer.insertAdjacentHTML("beforeend", '<div class="server-meta">No servers found</div>');
          } else {
            servers.slice(0, 12).forEach((s) => {
              const item = document.createElement("div");
              // The live route gets the emerald tint and check, as on the Mac.
              const current = Boolean(st.running) && st.country === c.code &&
                ((st.hostname && s.hostname === st.hostname) || (st.server && (s.ip === st.server || s.hostname === st.server)));
              item.className = "server-item" + (s.reachable === false ? " down" : "") + (current ? " active" : "");
              const rtt = s.reachable === false
                ? '<span class="ping-text ping-down">Down</span>'
                : s.ping_ms
                  ? `<span class="ping-text ${pingClass(s.ping_ms)}"${s.measured_ping_ms ? ' title="Measured from the gateway"' : ""}>${escapeHtml(fmtPing(s.ping_ms))}</span>`
                  : "";
              const srvPlace = P.serverPlace(s);
              const scls = String(s.provider || "").replace(/[^a-z0-9-]/gi, "");
              item.innerHTML = `
                <span class="route-dot ${scls}" aria-hidden="true"></span>
                <div class="server-main">
                  <div class="server-city">${escapeHtml(srvPlace || s.hostname || s.ip)}</div>
                  <div class="server-meta">${srvPlace ? escapeHtml(s.hostname || s.ip) + " · " : ""}${escapeHtml(s.provider_name)} · ${escapeHtml((s.proto || "udp").toUpperCase())} ${escapeHtml(s.port)}</div>
                </div>
                ${rtt}
                <span class="route-check" aria-hidden="true"></span>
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
          group.appendChild(drawer);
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
      renderQuickPills(true);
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
    renderQuickPills(true);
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
      renderQuickPills(true);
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
    renderQuickPills(true);
  }

  function quickPillItems() {
    const items = [];
    const seen = new Set();
    state.favoriteItems.forEach((f) => {
      const key = f.country + "|" + (f.provider || "");
      if (seen.has(key)) return;
      seen.add(key);
      items.push({ country: f.country, provider: f.provider || null, label: f.label || "", fav: true });
    });
    const available = state.countries.length ? new Set(state.countries.map((c) => c.code)) : null;
    // The home server's own country (e.g. Cambodia) is always one tap away.
    const home = homeExit(state.status);
    if (home && !items.some((i) => i.country === home.country && !i.provider)) {
      items.push({ country: home.country, provider: null, label: "", fav: false, home: true });
    }
    QUICK_COUNTRIES.forEach((code) => {
      if (available && !available.has(code)) return;
      if (items.some((i) => i.country === code && !i.provider)) return;
      items.push({ country: code, provider: null, label: "", fav: false });
    });
    return items.slice(0, QUICK_MAX);
  }

  // Favorites plus a few popular countries: switching is one tap, no scrolling.
  function renderQuickPills(force = false) {
    const list = $("quickPills");
    if (!list) return;
    const items = quickPillItems();
    const st = state.status;
    const activeCode = st.running ? st.country : null;
    const key = JSON.stringify([items, activeCode, Boolean(state.action), I18N.lang(), state.countries.length]);
    if (!force && key === state.quickPillsKey) return;
    state.quickPillsKey = key;
    list.innerHTML = "";
    items.forEach((f) => {
      const c = state.countries.find((x) => x.code === f.country);
      const fullName = (c && c.name) || f.country;
      const short = f.fav ? (f.label || fullName) : f.home ? "Home" : f.country;
      const chip = document.createElement("button");
      chip.type = "button";
      chip.setAttribute("role", "listitem");
      const active = activeCode === f.country &&
        (!f.provider || (!isAutoMode(st) && st.provider === f.provider));
      chip.className = "quick-pill" + (active ? " active" : "") + (f.fav ? " fav" : "") + (f.home ? " home" : "");
      chip.disabled = Boolean(state.action);
      const prov = f.provider
        ? `<span class="fav-prov">${escapeHtml(providerLabel(f.provider))}</span>`
        : "";
      chip.innerHTML = `<span class="flag" aria-hidden="true">${flagOf(f.country)}</span>` +
        `<span class="fav-name">${escapeHtml(short)}</span>${prov}`;
      const label = f.provider
        ? `${fullName}, ${providerLabel(f.provider)}`
        : f.home ? `${fullName}, ${providerLabel("home")}` : fullName;
      chip.setAttribute("aria-label", f.fav ? t("fav.connect", { label }) : t("list.connectTo", { country: label }));
      if (active) chip.setAttribute("aria-current", "true");
      chip.onclick = () => connectCountry(f.country, f.provider || null);
      list.appendChild(chip);
    });
    const all = document.createElement("button");
    all.type = "button";
    all.setAttribute("role", "listitem");
    all.className = "quick-pill all";
    all.textContent = t("quick.all");
    all.onclick = showAllCountries;
    list.appendChild(all);
  }

  function showAllCountries() {
    const picker = $("countryPicker");
    const reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    picker.scrollIntoView({ behavior: reduce ? "auto" : "smooth", block: "start" });
    // Only focus search with a keyboard; on phones it would pop the keyboard up.
    if (isDesktopPlatform(state.platform)) $("searchInput").focus({ preventScroll: true });
  }

  function sleep(ms) {
    return new Promise((r) => setTimeout(r, ms));
  }

  // Poll fast until the gateway finishes connecting/disconnecting. Each poll is a
  // short request, so mobile Safari never hits a long-request timeout.
  // A disconnect polls sooner at first so the UI settles as soon as it is done.
  async function waitForTransition(disconnecting = false) {
    const deadline = Date.now() + TRANSITION_TIMEOUT_MS;
    let failures = 0;
    let polls = 0;
    while (Date.now() < deadline) {
      const early = disconnecting ? POLL_DISCONNECT_MS[polls] : undefined;
      polls += 1;
      await sleep(early || POLL_BUSY_MS);
      try {
        state.status = await api("/api/status");
        failures = 0;
        noteGateway(true);
        renderStatus();
        if (!state.status.connecting && !state.status.disconnecting) return true;
      } catch (err) {
        if (err instanceof UnauthorizedError) return false;
        failures += 1; // route switches can drop a request or two; keep polling
        if (failures > TRANSITION_DROPS_OK) noteGateway(false);
        if (failures > 20) return false;
      }
    }
    return false;
  }

  async function runTransition(action, path, body, expectRunning) {
    if (state.action) return;
    state.action = action;
    state.transitionExpect = null;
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
      const settled = await waitForTransition(action === "disconnecting");
      const st = state.status;
      if (st.error) showError(st.error, "status");
      else if (!settled && gatewayDown()) showError(t("net.unreachable"), "network");
      else if (!settled) {
        // Cleared by renderStatus once a later poll sees it end as asked.
        state.transitionExpect = expectRunning;
        showError(t("err.slow"), "transition");
      }
      else if (Boolean(st.running) === expectRunning) showError("");
    } finally {
      state.action = null;
      if (state.status.running) {
        // New tunnel: forget the old answer and re-check, retrying while the
        // phone's tunnel settles onto the new exit.
        verifyDeviceIp({ force: true, settle: 2, reset: true });
      } else {
        clearVerify();
      }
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
    // The provider filter only applies where that provider has servers: the
    // power button and quick pills may name a country it does not cover.
    const row = state.countries.find((c) => c.code === code);
    const filterFits = state.selectedProvider !== "all" &&
      (!row || (row.providers || []).includes(state.selectedProvider));
    const chosen = provider || (filterFits ? state.selectedProvider : "auto");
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
    if (!state.action && (!state.loaded || !state.catalogLoaded)) {
      // The first load came back incomplete (slow or unreachable gateway):
      // finish it now instead of leaving "Loading regions..." up for good.
      return loadAll({ retry: true });
    }
    try {
      if (!state.action) {
        state.status = await api("/api/status");
        noteGateway(true);
        renderStatus();
        maybeForceSetup();
      }
    } catch (err) {
      if (!(err instanceof UnauthorizedError)) noteGateway(false);
    }
    const busy = state.status.connecting || state.status.disconnecting;
    schedulePoll(busy ? POLL_BUSY_MS : POLL_IDLE_MS);
  }

  // Each part renders as soon as it is known: a slow /api/status must not
  // throw away the country list that did arrive (and the other way round).
  // Boot, Refresh, unlock and "online" load everything; the status poll
  // passes retry while that first load is still incomplete.
  let loadAllInflight = null;
  function loadAll({ retry = false } = {}) {
    if (!loadAllInflight) {
      loadAllInflight = loadAllOnce(retry === true).finally(() => { loadAllInflight = null; });
    }
    return loadAllInflight;
  }

  // How long a catalog part that failed waits before the poll asks again.
  const CATALOG_RETRY_MS = [5000, 10000, 20000, 40000, 60000];

  async function loadAllOnce(retry) {
    const settle = (p) => p.then((value) => ({ value }), (error) => ({ error }));
    // A retry polls status as usual and refetches only the catalog parts
    // still missing, once their backoff is over.
    const catalogDue = !retry || Date.now() >= state.catalogRetryAt;
    const part = (loaded, path) =>
      (catalogDue && !(retry && loaded) ? settle(api(path)) : Promise.resolve({ skipped: true }));
    const [st, provs, countries] = await Promise.all([
      settle(api("/api/status")),
      part(state.providersLoaded, "/api/providers"),
      part(state.countriesLoaded, "/api/countries"),
    ]);
    const failed = [st, provs, countries].find((r) => r.error);
    if (failed && failed.error instanceof UnauthorizedError) return;
    try {
      if (provs.value) {
        state.providers = provs.value.providers || [];
        state.providersLoaded = true;
      }
      if (countries.value) {
        state.countries = countries.value.countries || [];
        state.countriesLoaded = true;
      }
      if (provs.error || countries.error) {
        state.catalogFailures += 1;
        state.catalogRetryAt = Date.now() +
          CATALOG_RETRY_MS[Math.min(state.catalogFailures, CATALOG_RETRY_MS.length) - 1];
      } else if (provs.value || countries.value) {
        state.catalogFailures = 0;
      }
      state.catalogLoaded = state.providersLoaded && state.countriesLoaded;
      const firstAnswer = !st.error && !state.loaded;
      if (!st.error) {
        state.status = st.value;
        state.loaded = true;
        noteGateway(true);
        if (!failed && !st.value.error && state.catalogLoaded) showError("");
        renderStatus();
        maybeForceSetup();
      } else {
        noteGateway(false);
      }
      // A missing catalog part keeps its error up between backed-off retries;
      // anything else goes with the next good status poll.
      if (failed) showError(failed.error.message, failed === st || state.catalogLoaded ? "network" : "catalog");
      if (provs.value) renderProviders();
      if (countries.value) {
        renderCountries();
        renderQuickPills(true);
        // Fill in measured latency in the background without blocking the UI.
        pingCountries({ quiet: true });
      }
      // sheets.js fills its tiles once the gateway answers with this token:
      // on every full load, but only on the first answer of a retried one.
      if (!st.error && (!retry || firstAnswer)) document.dispatchEvent(new CustomEvent("freevpn:loaded"));
      // A launch URL that arrived while the gateway was not answering yet.
      if (state.loaded && state.pendingLaunch) runLaunch(state.pendingLaunch);
    } catch (err) {
      // Never let a render bug stop the status poll for good.
      if (!(err instanceof UnauthorizedError)) showError(err.message);
    }
    schedulePoll(POLL_IDLE_MS);
  }

  async function loadWireGuardConfig(endpointHost = "") {
    const dlError = $("wgDownloadError");
    dlError.hidden = true;
    $("qrBox").innerHTML = '<div class="empty-msg">Generating QR code...</div>';
    try {
      const qs = endpointHost ? "?endpoint=" + encodeURIComponent(endpointHost) : "";
      const res = await api("/api/wireguard/config" + qs);
      state.wgConfigText = res.config || "";
      state.wgEndpoint = res.endpoint || "";
      $("customEndpointInput").value = res.endpoint || "";
      bindDownload($("downloadConfBtn"), "/api/wireguard/config?download=1" +
        (endpointHost ? "&endpoint=" + encodeURIComponent(endpointHost) : ""), "freevpn.conf",
        // The QR stays on screen; wgLiveBanner is rewritten by every status poll.
        (msg) => { dlError.textContent = msg; dlError.hidden = false; });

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
    if (st.running && !isAutoMode(st) && !state.action) {
      connectCountry(st.country, "auto");
    } else if (!st.running && !state.action) {
      if ($("providerPills").hidden) $("providerFilter").click();
      showAllCountries();
    }
  };
  $("pingBtn").onclick = () => pingCountries({ force: true });
  $("providerFilter").onclick = () => {
    const pills = $("providerPills");
    pills.hidden = !pills.hidden;
    $("providerFilter").setAttribute("aria-expanded", pills.hidden ? "false" : "true");
    if (!pills.hidden) {
      const active = pills.querySelector(".prov-pill.active");
      if (active) active.scrollIntoView({ block: "nearest", inline: "nearest" });
    }
  };
  $("refreshBtn").onclick = loadAll;
  $("dismissErrorBtn").onclick = () => showError("");
  $("searchInput").oninput = (e) => {
    state.search = e.target.value;
    renderCountries();
  };

  $("copyIpBtn").onclick = async () => {
    if (!state.status.ip) return;
    const btn = $("copyIpBtn");
    try {
      await navigator.clipboard.writeText(state.status.ip);
      btn.classList.add("copied");
      btn.title = t("btn.copied");
      btn.setAttribute("aria-label", t("btn.copied"));
      announce(t("btn.copied"));
      clearTimeout(btn._copiedTimer);
      btn._copiedTimer = setTimeout(() => {
        btn.classList.remove("copied");
        btn.title = t("btn.copy");
        btn.setAttribute("aria-label", t("btn.copy"));
      }, 1400);
    } catch (_) {}
  };
  // The IP itself is the copy target too.
  $("ipValue").onclick = () => {
    if (!$("copyIpBtn").hidden) $("copyIpBtn").click();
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

  // The result shows in the hero, like the Mac's speed test line.
  $("speedTestBtn").onclick = async () => {
    $("speedTestBtn").disabled = true;
    $("speedTestBtn").textContent = "Testing...";
    $("speedTestText").textContent = t("tele.testing");
    $("speedTestLine").classList.add("running");
    $("speedTestLine").hidden = false;
    try {
      const res = await api("/api/speedtest", { method: "POST", body: "{}" });
      if (res.ok) {
        $("speedTestText").textContent = `Speed Test: ${res.download_mbps} Mbps · ${res.latency_ms} ms (${res.country_code || "?"})`;
      } else {
        $("speedTestLine").hidden = true;
        showError(res.error || "Speed test failed");
      }
    } catch (err) {
      $("speedTestLine").hidden = true;
      showError(err.message);
    } finally {
      $("speedTestLine").classList.remove("running");
      $("speedTestBtn").disabled = false;
      $("speedTestBtn").textContent = "Speed Test";
    }
  };
  $("dismissSpeedBtn").onclick = () => {
    $("speedTestLine").hidden = true;
  };

  // The top bar repeats the status only once the hero card has scrolled away.
  if ("IntersectionObserver" in window) {
    new IntersectionObserver((entries) => {
      entries.forEach((e) => document.body.classList.toggle("hero-away", !e.isIntersecting));
    }, { rootMargin: "-56px 0px 0px 0px" }).observe($("heroCard"));
  }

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
    const p = state.protection;
    const country = currentCountry().name;
    const n = Number(st.tunnel_active_conns) || 0;
    if (st.running && p.verified) {
      banner.textContent = t("setup.protected", { country });
      banner.className = "wg-live-banner connected";
    } else if (st.running && p.bypassed) {
      banner.textContent = t("tunnel.notRouted", { device: state.verify.ip, vpn: st.ip });
      banner.className = "wg-live-banner";
    } else if (st.running && st.tunnel_connected && p.kind === "verifying") {
      banner.textContent = t("tunnel.checking");
      banner.className = "wg-live-banner ready";
    } else if (st.tunnel_ready === false) {
      banner.textContent = t("tunnel.engineDown");
      banner.className = "wg-live-banner";
    } else if (st.tunnel_connected) {
      banner.textContent = t("tunnel.linked") + (n ? ` · ${n} active` : "");
      banner.className = "wg-live-banner ready";
    } else {
      banner.textContent = t("tunnel.ready");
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
      if (cfg.relay_enabled && !state.relay) loadRelayConfig();
      else applyPlatformGuide();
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
    bindDownload($("downloadOvpnBtn"), dl, "freevpn.ovpn", (msg) => { banner.textContent = msg; });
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
  // Default view is one OS-specific path: install Hiddify, tap Import. On a
  // desktop it is a pairing QR that finishes the same steps on the phone.
  // Direct OpenVPN, WireGuard and Tailscale live under "Other methods".

  const SETUP_PANELS = { tunnel: "panelTunnel", ovpn: "panelOvpn", wireguard: "panelWireguard" };
  let setupTab = "tunnel";

  function switchSetupTab(tab) {
    setupTab = tab;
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

  // -- Apple Network Relay: a .mobileconfig profile, no VPN app ------------

  function relayEnabled() {
    return Boolean(
      (state.relay && state.relay.enabled) ||
      (state.tunnel && state.tunnel.relay_enabled) ||
      state.status.relay_enabled
    );
  }

  // The relay is the primary path on iPhone/iPad whenever the gateway has it.
  function relayPrimary() {
    return state.platform === "ios" && relayEnabled();
  }

  // Same-origin path, so it works whichever host the PWA was opened on.
  // Phone Setup links to /install, a full page that downloads the profile in a
  // hidden frame and comes back to /setup when the person returns from
  // Settings. A direct link to the profile left a blank page on some iPhones.
  // &v= is the setup version this profile completes: /install records it
  // (RELAY_DL_VER_KEY) once the download starts, and maybeForceSetup lets
  // the person out of a forced setup when they come back.
  function relayInstallHref(os) {
    const profile = relayProfileHref();
    if (profile === "#") return "#";
    const ver = requiredSetupVersion(state.relay) || requiredSetupVersion(state.status);
    return "/install?os=" + os + "&p=" + encodeURIComponent(profile) + (ver ? "&v=" + ver : "");
  }

  function relayProfileHref() {
    const url = state.relay && state.relay.mobileconfig_url;
    if (!url) return "#";
    let path;
    try {
      const u = new URL(url, window.location.origin);
      path = u.pathname + u.search;
    } catch (_) {
      return "#";
    }
    if (state.tunnelOrigin) path += "&origin=" + encodeURIComponent(state.tunnelOrigin);
    return path;
  }

  async function loadRelayConfig() {
    const qs = state.tunnelOrigin ? "?origin=" + encodeURIComponent(state.tunnelOrigin) : "";
    try {
      const cfg = await apiOptional("/api/relay/config" + qs);
      state.relay = cfg && cfg.ok ? cfg : null;
    } catch (_) {
      state.relay = null;
    }
    $("installRelayBtn").href = relayInstallHref("ios");
    $("macRelayBtn").href = relayInstallHref("macos");
    applyPlatformGuide();
    renderSetupProgress();
  }

  function applyPlatformGuide() {
    const plat = state.platform;
    const desktop = isDesktopPlatform(plat);
    const relay = relayPrimary();
    $("guideDesktop").hidden = !desktop || state.desktopShowSteps;
    $("guideMobile").hidden = desktop && !state.desktopShowSteps;
    $("guideRelay").hidden = !relay;
    $("macRelay").hidden = !(plat === "macos" && relayEnabled());
    // Hiddify stays one tap away: inside "Prefer an app?" when the relay leads.
    const alt = $("hiddifyAlt");
    const mobile = $("guideMobile");
    alt.hidden = !relay;
    if (relay && mobile.parentNode !== alt) alt.appendChild(mobile);
    else if (!relay && mobile.parentNode === alt) alt.after(mobile);
    const store = $("storeLink");
    const storeAlt = $("storeLinkAlt");
    if (plat === "android") {
      store.href = STORE_LINKS.android;
      store.textContent = t("setup.storeAndroid");
      storeAlt.hidden = true;
    } else {
      store.href = STORE_LINKS.ios;
      store.textContent = t("setup.storeIos");
      // On a desktop the steps may be for either phone, so offer both stores.
      storeAlt.hidden = !desktop;
      storeAlt.href = STORE_LINKS.android;
      storeAlt.textContent = t("setup.storeAndroid");
    }
    $("step1Title").textContent = t("setup.install");
    // Streisand is iOS-only; v2rayNG (Android) imports the copied link.
    $("openStreisandBtn").hidden = plat === "android";
    $("copyVlessBtn").textContent = plat === "android" ? t("setup.copyV2ray") : t("setup.copyLink");
  }

  // The celebration only shows once this device is verified on the VPN.
  function renderSetupProgress() {
    if ($("setupModal").hidden) return;
    const st = state.status;
    const p = state.protection;
    const linked = phoneLinked(st);
    const name = currentCountry().name;
    const busy = Boolean(st.connecting) || state.action === "connecting";
    let doneText = "";
    if (st.running && p.verified) doneText = t("setup.protected", { country: name });
    else if (linked && busy) doneText = t("setup.starting", { country: name });
    else if (linked && st.running && p.kind === "verifying") doneText = t("setup.checking");
    else if (linked && !st.running) doneText = t("setup.linkedOff");
    const done = Boolean(doneText);
    $("phoneProgress").hidden = done;
    $("phoneDone").hidden = !done;
    if (done) {
      $("phoneDoneText").textContent = doneText;
      $("phoneDone").className = "phone-done" + (p.verified ? " ok" : " pending");
      if (p.verified && state.phoneWasLinked === false) announce(doneText);
    } else {
      const waitingForScan = isDesktopPlatform(state.platform) && !state.desktopShowSteps;
      $("phoneProgressText").textContent = st.running && p.bypassed
        ? t(relayPrimary() ? "setup.notRoutedRelay" : "setup.notRouted")
        : st.running && p.kind === "failed"
          ? t("setup.checkFailed")
          : waitingForScan
            ? t("setup.waitScan")
            : state.setupStep === 2
              ? t(relayPrimary() ? "relay.step2of2" : "setup.step2of2")
              : t("setup.step1of2");
    }
    renderRelayVerify();
    renderRelayDownload();
    state.phoneWasLinked = Boolean(p.verified);
  }

  // Green only once this iPhone's own egress IP matches the gateway VPN IP.
  function renderRelayVerify() {
    if ($("guideRelay").hidden) return;
    const st = state.status;
    const p = state.protection;
    const v = state.verify;
    let kind = "pending";
    let text;
    const ready = st.relay_ready !== undefined ? st.relay_ready : (state.relay ? state.relay.ready : true);
    if (relayEnabled() && ready === false) {
      kind = "warn";
      text = t("relay.notReady");
    } else if (!st.running) {
      text = t("relay.vpnOff");
    } else if (p.verified) {
      kind = "ok";
      text = t("relay.verified", { ip: v.ip || st.ip || "" });
    } else if (p.bypassed && v.ip) {
      kind = "warn";
      text = t("relay.notRouted", { ip: v.ip });
    } else if (p.kind === "failed") {
      kind = "warn";
      text = t("relay.checkFailed");
    } else if (v.status === "checking" || p.kind === "verifying") {
      text = t("relay.checking");
    } else {
      text = t("relay.waiting");
    }
    $("relayVerify").className = "relay-verify " + kind;
    $("relayVerifyText").textContent = text;
  }

  // -- forced setup update ---------------------------------------------------
  // A gateway whose setup_version is newer than the one this browser finished
  // opens Phone Setup locked (no close button, backdrop or Esc) until the
  // person reinstalls the relay profile, imports into a VPN app, or confirms
  // they are done. Older gateways send no setup_version and never force it.

  function requiredSetupVersion(src) {
    const req = Math.floor(Number(src && src.setup_version) || 0);
    return req >= FORCED_SETUP_MIN ? req : 0;
  }

  function needsSetupUpdate(st) {
    const req = Number(st && st.setup_version) || 0;
    if (req < FORCED_SETUP_MIN) return false;
    return (Number(readStore(SETUP_VERSION_KEY, "0")) || 0) < req;
  }

  function relayDownloadVersion() {
    const raw = readStore(RELAY_DL_VER_KEY, "");
    return /^\d{1,5}$/.test(raw) ? Number(raw) : 0;
  }

  function setSetupLocked(locked) {
    const entry = sheetStack.find((s) => s.id === "setupModal");
    if (entry) entry.locked = locked;
  }

  function renderSetupGate() {
    const forced = state.setupForced;
    $("closeSetupBtn").hidden = forced;
    $("setupUpdateBanner").hidden = !forced;
    $("setupUpdateFooter").hidden = !forced;
    const promoted = forced && state.setupActionTaken;
    $("setupUpdateConfirmBtn").classList.toggle("primary-btn", promoted);
    $("setupUpdateConfirmBtn").classList.toggle("secondary-btn", !promoted);
  }

  // Unlock Phone Setup (it stays open unless `close`).
  function releaseSetupGate({ close = false } = {}) {
    state.setupForced = false;
    state.setupActionTaken = false;
    setSetupLocked(false);
    renderSetupGate();
    if (close && !$("setupModal").hidden) closeSheet("setupModal");
  }

  // The person reinstalled, imported, downloaded a config, or confirmed:
  // remember the version so this browser is not forced again.
  function completeSetupUpdate({ close = false } = {}) {
    const req = requiredSetupVersion(state.status) || requiredSetupVersion(state.relay);
    if (req && (Number(readStore(SETUP_VERSION_KEY, "0")) || 0) < req) {
      writeStore(SETUP_VERSION_KEY, String(req));
    }
    releaseSetupGate({ close });
  }

  function markSetupAction() {
    if (!state.setupForced || state.setupActionTaken) return;
    state.setupActionTaken = true;
    renderSetupGate();
  }

  // Runs after each /api/status render.
  function maybeForceSetup() {
    const st = state.status;
    if (!needsSetupUpdate(st)) {
      // Finished in another tab, or the gateway stopped asking.
      if (state.setupForced) releaseSetupGate();
      return;
    }
    if (relayDownloadVersion() >= requiredSetupVersion(st)) {
      // Back from /install with the current profile: done. Phone Setup stays
      // open (if it is) so the person can watch this device verify.
      completeSetupUpdate();
      return;
    }
    if (!$("tokenModal").hidden) return;
    if (!state.setupForced) {
      state.setupForced = true;
      state.setupActionTaken = false;
    }
    if ($("setupModal").hidden) {
      openSetup();
    } else {
      setSetupLocked(true);
      renderSetupGate();
    }
  }

  function openSetup(tab = null) {
    state.setupStep = 1;
    state.phoneWasLinked = Boolean(state.protection.verified);
    resumeRelayDownload();
    openSheet("setupModal", state.setupForced
      ? { focus: "setupUpdateBanner", locked: true }
      : { focus: "closeSetupBtn" });
    renderSetupGate();
    applyPlatformGuide();
    renderSetupProgress();
    maybeAutoVerify(); // faster re-checks while the sheet waits for this phone
    if (state.relayDownload.at && !state.relayDownload.timer) {
      state.relayDownload.timer = setInterval(renderRelayDownload, 1000);
    }
    loadTunnelConfig();
    if (relayEnabled()) loadRelayConfig();
    if (!$("guideDesktop").hidden) loadPairing();
    if (tab) {
      $("otherMethods").open = true;
      switchSetupTab(tab);
    }
  }

  // Warm the gateway VPN up while the phone switches to the VPN app. Fire and
  // forget with keepalive: the deep link navigates away immediately.
  function preparePhone() {
    state.setupStep = 2;
    renderSetupProgress();
    const headers = { "Content-Type": "application/json" };
    if (state.token) headers.Authorization = "Bearer " + state.token;
    const body = state.tunnelOrigin ? { origin: state.tunnelOrigin } : {};
    try {
      fetch("/api/phone/prepare", {
        method: "POST",
        headers,
        body: JSON.stringify(body),
        cache: "no-store",
        keepalive: true,
      }).catch(() => undefined);
    } catch (_) {}
  }

  ["openHiddifyBtn", "openStreisandBtn", "openSingboxBtn"].forEach((id) => {
    $(id).addEventListener("click", (e) => {
      if ($(id).getAttribute("href") === "#") {
        // Config still loading: retry instead of jumping to the top.
        e.preventDefault();
        loadTunnelConfig();
        return;
      }
      preparePhone();
      completeSetupUpdate();
    });
  });

  // Step 1 of the no-app flow: warm the VPN up, then open /install, which
  // downloads the profile and records when (RELAY_DL_KEY). Back in Phone
  // Setup the Settings steps are highlighted until iOS drops the profile.
  // There is no "Open Settings" link: iOS 27 Safari refuses App-prefs: URLs.
  function renderRelayDownload() {
    const started = state.relayDownload.at > 0;
    const left = started ? state.relayDownload.at + PROFILE_PENDING_MS - Date.now() : 0;
    const live = started && left > 0;
    $("guideRelay").classList.toggle("downloaded", live);
    $("installRelayBtn").classList.toggle("primary-btn", !live);
    $("installRelayBtn").classList.toggle("secondary-btn", live);
    $("installRelayBtn").textContent = t(started ? "relay.downloadAgain" : "relay.install");
    $("macSettingsBtn").hidden = !started;
    const expiry = $("relayExpiry");
    expiry.hidden = !started || state.protection.verified;
    if (live) {
      const secs = Math.ceil(left / 1000);
      expiry.textContent = t("relay.expires", {
        time: `${Math.floor(secs / 60)}:${String(secs % 60).padStart(2, "0")}`,
      });
    } else if (started) {
      expiry.textContent = t("relay.expired");
    }
    if (!live || $("setupModal").hidden) {
      clearInterval(state.relayDownload.timer);
      state.relayDownload.timer = null;
    }
  }

  // /install stores the download time; show its countdown when Phone Setup
  // opens again. Older than 30 minutes is a past attempt, not this one.
  function resumeRelayDownload() {
    const at = Number(readStore(RELAY_DL_KEY, "0")) || 0;
    const age = Date.now() - at;
    if (at <= state.relayDownload.at || age < 0 || age > 30 * 60 * 1000) return;
    state.relayDownload.at = at;
    if (age < PROFILE_PENDING_MS) state.setupStep = 2;
  }

  ["installRelayBtn", "macRelayBtn"].forEach((id) => {
    $(id).addEventListener("click", (e) => {
      if ($(id).getAttribute("href") === "#") {
        e.preventDefault();
        loadRelayConfig();
        return;
      }
      // Warm the VPN up; keepalive lets the request outlive this page.
      preparePhone();
      // /install completes a forced setup once the profile is handed over.
      markSetupAction();
    });
  });
  $("relayRecheckBtn").onclick = () => verifyDeviceIp({ force: true });

  // -- magic pairing (desktop QR -> phone, no token typing) -----------------

  const pairing = { url: "", expiresAt: 0, timer: null, loading: false };

  async function loadPairing() {
    if (pairing.loading) return;
    pairing.loading = true;
    const box = $("pairQrBox");
    box.classList.remove("expired");
    box.innerHTML = `<div class="empty-msg">${escapeHtml(t("pair.generating"))}</div>`;
    $("pairExpiry").textContent = "";
    try {
      const body = { ttl: PAIR_TTL };
      if (state.tunnelOrigin) body.origin = state.tunnelOrigin;
      const res = await apiOptional("/api/pair", { method: "POST", body: JSON.stringify(body) });
      if (res && res.ok) {
        pairing.url = res.pair_url;
        // Count down on the local clock; the server clock may be skewed.
        pairing.expiresAt = Date.now() + (Number(res.ttl) || PAIR_TTL) * 1000;
        box.innerHTML = res.qr_svg ||
          `<div class="empty-msg">${escapeHtml(res.pair_url)}</div>`;
      } else {
        // Older gateway without pairing: point the phone at /setup instead.
        pairing.url = (state.tunnelOrigin || window.location.origin) + "/setup";
        pairing.expiresAt = 0;
        box.innerHTML = `<div class="empty-msg">${escapeHtml(t("pair.unavailable"))}<br><span class="mono">${escapeHtml(pairing.url)}</span></div>`;
      }
    } catch (err) {
      pairing.url = "";
      box.innerHTML = `<div class="empty-msg">${escapeHtml(err.message)}</div>`;
    } finally {
      pairing.loading = false;
      startPairCountdown();
    }
  }

  function startPairCountdown() {
    clearInterval(pairing.timer);
    const tick = () => {
      if ($("setupModal").hidden || $("guideDesktop").hidden) {
        clearInterval(pairing.timer);
        return;
      }
      if (!pairing.expiresAt) {
        $("pairExpiry").textContent = "";
        return;
      }
      const left = Math.round((pairing.expiresAt - Date.now()) / 1000);
      if (left <= 0) {
        $("pairExpiry").textContent = t("pair.expired");
        $("pairQrBox").classList.add("expired");
        clearInterval(pairing.timer);
        return;
      }
      const mm = Math.floor(left / 60);
      const ss = String(left % 60).padStart(2, "0");
      $("pairExpiry").textContent = t("pair.expires", { time: `${mm}:${ss}` });
    };
    tick();
    pairing.timer = setInterval(tick, 1000);
  }

  async function claimPairing(code) {
    try {
      const res = await fetch("/api/pair/claim", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        cache: "no-store",
        body: JSON.stringify({ code }),
      });
      let data = {};
      try { data = await res.json(); } catch (_) {}
      if (res.ok && data.ok) {
        if (data.token) {
          state.token = data.token;
          writeStore("freevpn_token", data.token);
        }
        announce(t("pair.paired"));
        return true;
      }
      showError(data.error || t("pair.invalid"));
    } catch (_) {
      showError(t("pair.invalid"));
    }
    return false;
  }

  $("copyPairBtn").onclick = () => copyText($("copyPairBtn"), pairing.url, t("pair.copy"));
  $("regenPairBtn").onclick = loadPairing;
  $("showPhoneStepsBtn").onclick = () => {
    state.desktopShowSteps = true;
    applyPlatformGuide();
    renderSetupProgress();
  };
  $("phoneDoneBtn").onclick = () => completeSetupUpdate({ close: true });
  $("setupUpdateConfirmBtn").onclick = () => completeSetupUpdate({ close: true });
  // Downloading a WireGuard or OpenVPN config is a finished setup too.
  // bindDownload owns onclick, so listen alongside it.
  ["downloadConfBtn", "downloadOvpnBtn"].forEach((id) => {
    $(id).addEventListener("click", () => {
      if ($(id).getAttribute("href") !== "#") completeSetupUpdate();
    });
  });
  // Steps that lead somewhere else first: the confirm button turns primary.
  ["copyPairBtn", "storeLink", "storeLinkAlt", "toggleTunnelQrBtn", "copyConfBtn"].forEach((id) => {
    $(id).addEventListener("click", markSetupAction);
  });
  $("otherMethods").addEventListener("toggle", () => {
    if ($("otherMethods").open) switchSetupTab(setupTab);
  });

  async function copyText(btn, text, label) {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      btn.textContent = t("btn.copied") + "!";
      setTimeout(() => { btn.textContent = label; }, 1400);
    } catch (_) {}
  }

  $("setupBtn").onclick = () => openSetup();
  $("deviceNoticeText").onclick = () => {
    if (state.protection.kind === "failed") verifyDeviceIp({ force: true });
    else openSetup();
  };
  $("noticeSetupBtn").onclick = () => openSetup();
  $("noticeRecheckBtn").onclick = () => verifyDeviceIp({ force: true });
  $("noticeRotateBtn").onclick = () => rotate();
  $("verifyBtn").onclick = () => verifyDeviceIp({ force: true });
  $("phoneCallout").onclick = () => openSetup();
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
  $("copyVlessBtn").onclick = () => {
    completeSetupUpdate();
    preparePhone();
    const label = state.platform === "android" ? t("setup.copyV2ray") : t("setup.copyLink");
    copyText($("copyVlessBtn"), state.tunnel && state.tunnel.vless_uri, label);
  };
  $("toggleTunnelQrBtn").onclick = () => {
    const box = $("tunnelQrBox");
    box.hidden = !box.hidden;
    $("toggleTunnelQrBtn").textContent = box.hidden ? "Show QR Code" : "Hide QR Code";
    $("toggleTunnelQrBtn").setAttribute("aria-expanded", box.hidden ? "false" : "true");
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

  // -- compact home: Details & tools collapse --------------------------------
  // Collapsed by default on phones, open on wider screens; a tap is remembered.

  (function initDetails() {
    const details = $("detailsTools");
    const saved = readStore("freevpn_details_open", "");
    const wide = window.matchMedia ? window.matchMedia("(min-width: 601px)").matches : true;
    details.open = saved ? saved === "1" : wide;
    details.querySelector("summary").addEventListener("click", () => {
      setTimeout(() => {
        writeStore("freevpn_details_open", details.open ? "1" : "0");
        if (details.open) drawSparkline();
      }, 0);
    });
  })();

  // -- launch URLs: magic pairing, /setup, home-screen + Shortcuts actions ---
  //   /setup[?pair=CODE]            open Phone Setup (claim the code first)
  //   /?action=toggle|disconnect|rotate|setup
  //   /?action=connect&country=XX

  function readLaunch() {
    const params = new URLSearchParams(window.location.search);
    const path = window.location.pathname.replace(/\/+$/, "") || "/";
    return {
      pair: (params.get("pair") || "").trim(),
      action: (params.get("action") || "").trim().toLowerCase(),
      country: (params.get("country") || "").trim().toUpperCase(),
      nonce: (params.get("n") || "").trim(),
      setup: path === "/setup",
    };
  }

  function cleanLaunchUrl(launch) {
    if (!launch.pair && !launch.action && !launch.setup && !window.location.search) return;
    // Drop one-time codes and actions so a reload or share never replays them.
    try { history.replaceState(null, "", "/" + window.location.hash); } catch (_) {}
  }

  // A state-changing launch URL runs unasked only when it came from our own
  // Shortcut: it carries this install's nonce (see Settings) AND arrives like a
  // Home Screen launch (no referrer, installed app). An in-scope link opened
  // from another site or app, or the static manifest shortcuts, ask first.
  function launchIsFirstParty() {
    if (document.referrer !== "") return false;
    const standalone = window.matchMedia && window.matchMedia("(display-mode: standalone)").matches;
    return Boolean(standalone || navigator.standalone === true);
  }

  function launchHasNonce(launch) {
    return Boolean(launch.nonce) && launch.nonce === shortcutNonce();
  }

  function confirmLaunch(launch) {
    const label = launch.action + (launch.action === "connect" && launch.country ? " " + launch.country : "");
    return window.confirm(t("launch.confirm", { action: label }));
  }

  function runLaunch(launch) {
    if (!launch) return;
    if (!state.loaded) {
      state.pendingLaunch = launch;
      return;
    }
    state.pendingLaunch = null;
    const st = state.status;
    if (launch.pair || launch.setup || launch.action === "setup") {
      openSetup();
      return;
    }
    if (state.action) return;
    if (!["toggle", "connect", "disconnect", "rotate"].includes(launch.action)) return;
    if (!(launchHasNonce(launch) && launchIsFirstParty()) && !confirmLaunch(launch)) {
      announce(t("launch.cancelled"));
      return;
    }
    if (launch.action === "toggle") {
      window.FreeVPNApp.toggleConnection();
    } else if (launch.action === "connect") {
      const cc = /^[A-Z]{2}$/.test(launch.country) ? launch.country : state.selectedCountry;
      if (st.running && st.country === cc) announce(t("hero.connectedTo", { country: cc }));
      else connectCountry(cc);
    } else if (launch.action === "disconnect") {
      if (st.running) disconnect();
    } else if (launch.action === "rotate") {
      if (st.running) rotate();
      else connectCountry(state.selectedCountry);
    }
  }

  $("tokenForm").onsubmit = (e) => {
    e.preventDefault();
    const value = $("tokenInput").value.trim();
    if (!value) return;
    state.token = value;
    writeStore("freevpn_token", value);
    closeSheet("tokenModal");
    $("tokenInput").value = "";
    loadAll().then(() => runLaunch(state.pendingLaunch));
  };

  // Hooks for static/sheets.js (devices, history, diagnostics, settings).
  window.FreeVPNApp = {
    state,
    t,
    $,
    api,
    apiOptional,
    UnauthorizedError,
    bindDownload,
    escapeHtml,
    fmtBytes,
    flagOf,
    providerLabel,
    places: P,
    announce,
    showError,
    setBrowserOffline,
    renderNetBanner,
    copyText,
    openSheet,
    closeSheet,
    topSheet,
    openSetup,
    loadAll,
    rotate,
    verifyDeviceIp,
    readStore,
    writeStore,
    shortcutNonce,
    toggleConnection: () => {
      if (state.action) return;
      if (state.status.running) disconnect();
      else connectCountry(state.selectedCountry);
    },
    rerender: () => {
      renderStatus();
      renderProviders();
      renderCountries();
      renderQuickPills(true);
    },
  };

  document.addEventListener("visibilitychange", () => {
    if (document.hidden) {
      clearTimeout(state.pollTimer);
      clearTimeout(state.verifyTickTimer);
    } else {
      pollStatus();
      verifyOnReturn();
    }
  });
  window.addEventListener("focus", verifyOnReturn);
  window.addEventListener("online", verifyOnReturn);

  (async function boot() {
    const launch = readLaunch();
    // Back from /install (or a reload) lands on the history entry Phone Setup
    // pushed: reopen it there, on that same entry. Another sheet's entry is
    // stepped back off (popstate skips any more under it), so the first Back
    // press after the reload leaves instead of doing nothing.
    const restored = history.state && history.state.freevpnSheet;
    if (restored === "setupModal" && !launch.setup && !launch.pair && !launch.action) {
      sheetHistory.adopt = "setupModal";
      launch.setup = true;
    } else if (restored) {
      try { history.back(); } catch (_) {}
    }
    if (!sheetHistory.adopt) cleanLaunchUrl(launch);
    if (launch.pair) await claimPairing(launch.pair);
    await loadAll();
    const wanted = launch.pair || launch.setup || launch.action;
    if (wanted) runLaunch(launch);
  })();
})();
