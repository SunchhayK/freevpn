(() => {
  const PROVIDER_LABELS = {
    vpngate: "VPNGate",
    "vpngate-mirror": "VPNGate Mirror",
    riseup: "RiseupVPN",
    coopvpn: "CoopVPN",
  };

  const state = {
    status: {},
    providers: [],
    countries: [],
    serversByCountry: {},
    selectedCountry: localStorage.getItem("freevpn_country") || "US",
    selectedProvider: "all",
    expandedCountry: null,
    search: "",
    action: null,
    favorites: new Set(JSON.parse(localStorage.getItem("freevpn_favs") || "[]")),
    lastBytesIn: null,
    lastBytesOut: null,
    lastSampleAt: null,
    samples: [],
    wgConfigText: "",
    wgEndpoint: "",
  };

  const $ = (id) => document.getElementById(id);

  function providerLabel(id) {
    if (!id || id === "all") return "Auto";
    const found = state.providers.find((p) => p.id === id);
    return (found && found.name) || PROVIDER_LABELS[id] || id;
  }

  function flagOf(code) {
    const cc = (code || "").toUpperCase();
    if (cc.length !== 2) return "🌐";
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

  async function api(path, options = {}) {
    const res = await fetch(path, {
      cache: "no-store",
      headers: { "Content-Type": "application/json" },
      ...options,
    });
    const data = await res.json();
    if (!res.ok && !data.error) throw new Error("Request failed: " + res.status);
    return data;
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

    ctx.strokeStyle = "rgba(148,163,184,0.12)";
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

    plot("down", "#34d399", "rgba(52, 211, 153, 0.14)");
    plot("up", "#22d3ee", null);
  }

  function renderStatus() {
    const st = state.status;
    const running = Boolean(st.running);
    const isDisconnecting = state.action === "disconnecting" || Boolean(st.disconnecting);
    const isConnecting =
      !isDisconnecting &&
      (state.action === "connecting" || state.action === "rotating" || Boolean(st.connecting));
    const busy = isConnecting || isDisconnecting;
    const deviceBypassed = running && !busy && st.client_protected === false;

    if (running && st.country && state.selectedCountry !== st.country) {
      state.selectedCountry = st.country;
      localStorage.setItem("freevpn_country", st.country);
    }
    const code = (running && st.country) ? st.country : state.selectedCountry;
    const countryObj = state.countries.find((c) => c.code === code);
    const countryName = (running && st.country_name) || (countryObj && countryObj.name) || code;

    const visualState = busy ? "busy" : deviceBypassed ? "warn" : running ? "connected" : "";
    $("brandIcon").className = "brand-icon " + visualState;
    $("statusPill").className = "status-pill " + visualState;
    $("statusText").textContent = isDisconnecting
      ? "Disconnecting..."
      : isConnecting
        ? "Connecting..."
        : deviceBypassed
          ? "Not on VPN"
          : running
            ? "Protected"
            : "Unprotected";

    $("powerBtn").className = "power-btn " + visualState;
    $("powerBtn").disabled = busy;
    $("powerBtn").querySelector(".power-icon").hidden = busy;
    $("powerSpinner").hidden = !busy;

    $("activeFlag").textContent = flagOf(code);
    $("activeCountry").textContent = countryName;
    $("activeProvider").textContent = running
      ? (st.provider_name || providerLabel(st.provider))
      : providerLabel(state.selectedProvider);

    if (isDisconnecting) {
      $("activeSubtitle").textContent = st.status_detail || "Stopping VPN tunnel...";
    } else if (isConnecting && st.status_detail) {
      $("activeSubtitle").textContent = st.status_detail;
    } else if (isConnecting) {
      $("activeSubtitle").textContent = `Connecting to ${countryName}...`;
    } else if (running) {
      const subParts = [st.city, st.hostname].filter(Boolean);
      $("activeSubtitle").textContent = subParts.join(" · ") || st.server || "Connected";
    } else if (countryObj) {
      const ping = countryObj.best_ping_ms ? ` · ${countryObj.best_ping_ms} ms` : "";
      $("activeSubtitle").textContent = `${countryObj.servers} servers available${ping}`;
    } else {
      $("activeSubtitle").textContent = "Ready to connect";
    }

    const ipEl = $("ipValue");
    const noticeEl = $("deviceNotice");
    if (isDisconnecting) {
      $("ipLabel").textContent = "Status";
      ipEl.textContent = "Disconnecting...";
      ipEl.className = "ip-value";
      noticeEl.hidden = true;
    } else if (isConnecting) {
      $("ipLabel").textContent = "Status";
      ipEl.textContent = "Connecting...";
      ipEl.className = "ip-value";
      noticeEl.hidden = true;
    } else if (deviceBypassed) {
      $("ipLabel").textContent = "Your IP";
      ipEl.textContent = st.client_ip || "Not routed through VPN";
      ipEl.className = "ip-value mono";
      noticeEl.textContent =
        `Gateway is connected to ${countryName} (${st.ip}), but this device is NOT using it. ` +
        `Enable Tailscale -> Exit Node: ${st.ts_hostname || "freevpn-gateway"} (tap for setup).`;
      noticeEl.hidden = false;
    } else if (running && st.ip) {
      $("ipLabel").textContent = "Public IP";
      ipEl.textContent = st.ip;
      ipEl.className = "ip-value mono";
      noticeEl.hidden = true;
    } else {
      $("ipLabel").textContent = "Status";
      ipEl.textContent = running ? "Verifying..." : "Not connected";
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
      $("pingPill").textContent = st.ping_ms ? `Ping ${st.ping_ms} ms` : "Ping --";
    } else {
      state.lastSampleAt = null;
      state.samples = [];
      $("downRate").textContent = "0 B/s";
      $("upRate").textContent = "0 B/s";
      $("totalsPill").textContent = "↓ 0 B / ↑ 0 B";
      $("pingPill").textContent = "Ping --";
      drawSparkline();
    }

    const ks = st.killswitch !== false;
    $("killSwitchToggle").checked = ks;
    $("ksPill").textContent = ks ? "Kill Switch ON" : "Kill Switch OFF";
    $("ksPill").className = "pill" + (ks ? " ok" : "");

    const wgConnected = Boolean(st.wg_peer_connected);
    const tsRunning = Boolean(st.ts_running);
    if (tsRunning) {
      $("wgPill").textContent = "Tailscale Exit: ON";
      $("wgPill").className = "pill pill-btn ok";
    } else if (wgConnected) {
      $("wgPill").textContent = "WireGuard: ON";
      $("wgPill").className = "pill pill-btn ok";
    } else {
      $("wgPill").textContent = "iPhone Tunnel: Setup";
      $("wgPill").className = "pill pill-btn";
    }

    const wgBanner = $("wgLiveBanner");
    if (wgBanner) {
      wgBanner.textContent = wgConnected
        ? "iPhone WireGuard Connected!"
        : "Waiting for iPhone WireGuard handshake...";
      wgBanner.className = "wg-live-banner" + (wgConnected ? " connected" : "");
    }

    if (st.error) {
      showError(st.error);
    } else if (running) {
      showError("");
    }
  }

  function renderProviders() {
    const container = $("providerPills");
    const total = state.providers.reduce((sum, p) => sum + (p.server_count || 0), 0);
    const items = [
      { id: "all", label: `All ${total}` },
      ...state.providers.map((p) => ({ id: p.id, label: `${p.name} ${p.server_count || 0}` })),
    ];
    container.innerHTML = "";
    items.forEach((item) => {
      const btn = document.createElement("button");
      btn.className = "prov-pill" + (state.selectedProvider === item.id ? " active" : "");
      btn.textContent = item.label;
      btn.onclick = () => {
        state.selectedProvider = item.id;
        state.serversByCountry = {};
        renderProviders();
        renderCountries();
        renderStatus();
        if (state.expandedCountry) loadServers(state.expandedCountry);
      };
      container.appendChild(btn);
    });
  }

  function renderCountries() {
    const list = $("countryList");
    const q = state.search.trim().toLowerCase();
    const filtered = state.countries.filter((c) => {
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

    if (!filtered.length) {
      list.innerHTML = '<div class="empty-msg">No matching countries</div>';
      return;
    }

    const groups = {};
    const favs = filtered.filter((c) => state.favorites.has(c.code));
    if (favs.length) groups["Favorites"] = favs;
    filtered.forEach((c) => {
      const reg = c.region || "Other";
      if (!groups[reg]) groups[reg] = [];
      groups[reg].push(c);
    });

    list.innerHTML = "";
    Object.entries(groups).forEach(([region, items]) => {
      const hdr = document.createElement("div");
      hdr.className = "region-header";
      hdr.textContent = region;
      list.appendChild(hdr);

      items.forEach((c) => {
        const row = document.createElement("div");
        const isSel = c.code === (state.status.running ? state.status.country : state.selectedCountry);
        row.className = "country-row" + (isSel ? " selected" : "");
        row.onclick = () => connectCountry(c.code);

        const tags = (c.providers || [])
          .map((p) => `<span class="mini-tag ${p}">${providerLabel(p)}</span>`)
          .join("");
        const ping = c.best_ping_ms ? `${c.best_ping_ms}ms` : "";

        row.innerHTML = `
          <span class="flag">${flagOf(c.code)}</span>
          <div class="country-main">
            <div class="country-title">${c.name} <span class="country-count">${c.servers}</span></div>
            <div class="country-tags">${tags}</div>
          </div>
          <span class="ping-label">${ping}</span>
        `;

        const star = document.createElement("button");
        star.className = "star-btn" + (state.favorites.has(c.code) ? " fav" : "");
        star.textContent = state.favorites.has(c.code) ? "★" : "☆";
        star.onclick = (e) => {
          e.stopPropagation();
          if (state.favorites.has(c.code)) state.favorites.delete(c.code);
          else state.favorites.add(c.code);
          localStorage.setItem("freevpn_favs", JSON.stringify([...state.favorites]));
          renderCountries();
        };

        const exp = document.createElement("button");
        exp.className = "expand-btn";
        exp.textContent = state.expandedCountry === c.code ? "⌄" : "›";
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
          const servers = state.serversByCountry[c.code];
          if (!servers) {
            drawer.innerHTML = '<div class="server-meta">Loading servers...</div>';
          } else if (!servers.length) {
            drawer.innerHTML = '<div class="server-meta">No servers found</div>';
          } else {
            servers.slice(0, 12).forEach((s) => {
              const item = document.createElement("div");
              item.className = "server-item";
              item.innerHTML = `
                <div>
                  <div><strong>${s.hostname || s.ip}</strong></div>
                  <div class="server-meta">${s.provider_name} · ${(s.proto || "udp").toUpperCase()}:${s.port}</div>
                </div>
                <div class="ping-label">${s.ping_ms ? s.ping_ms + " ms" : ""}</div>
              `;
              item.onclick = () => connectCountry(c.code, s.provider, s.id);
              drawer.appendChild(item);
            });
          }
          list.appendChild(drawer);
        }
      });
    });
  }

  async function loadServers(code) {
    try {
      const qs = new URLSearchParams({ country: code, limit: "20" });
      if (state.selectedProvider !== "all") qs.set("provider", state.selectedProvider);
      const res = await api("/api/servers?" + qs.toString());
      state.serversByCountry[code] = res.servers || [];
      renderCountries();
    } catch (err) {
      showError(err.message);
    }
  }

  async function reconcileStatus(fallbackError, expectedRunning = null) {
    const delays = [700, 1000, 1400, 1800, 2200];
    let gotStatus = false;
    for (let i = 0; i < delays.length; i += 1) {
      await new Promise((r) => setTimeout(r, delays[i]));
      try {
        state.status = await api("/api/status");
        gotStatus = true;
        renderStatus();
        // If a connect or disconnect is still settling on the gateway, wait for completion.
        if (state.status.connecting || state.status.disconnecting) {
          const deadline = Date.now() + 35000;
          while ((state.status.connecting || state.status.disconnecting) && Date.now() < deadline) {
            await new Promise((r) => setTimeout(r, state.status.disconnecting ? 600 : 1200));
            try {
              state.status = await api("/api/status");
              renderStatus();
            } catch (_) {}
          }
        }
        break;
      } catch (_) {
        // Route switches (eth0 <-> tun0) briefly rebind Tailscale; retry quietly.
      }
    }
    if (!gotStatus) {
      if (fallbackError) showError(fallbackError);
      return;
    }
    if (state.status.error) {
      showError(state.status.error);
    } else if (expectedRunning === false && !state.status.running) {
      showError("");
    } else if (expectedRunning === true && state.status.running) {
      showError("");
    } else if (expectedRunning === null) {
      showError("");
    } else if (fallbackError) {
      showError(fallbackError);
    }
  }

  async function connectCountry(code, provider = null, serverId = null) {
    if (state.action) return;
    state.selectedCountry = code;
    localStorage.setItem("freevpn_country", code);
    state.action = "connecting";
    showError("");
    renderStatus();
    renderCountries();
    try {
      const res = await api("/api/connect", {
        method: "POST",
        body: JSON.stringify({
          country: code,
          provider: provider || (state.selectedProvider === "all" ? null : state.selectedProvider),
          server_id: serverId,
          killswitch: $("killSwitchToggle").checked,
        }),
      });
      state.status = res;
      if (res.error) showError(res.error);
    } catch (err) {
      await reconcileStatus(err.message, true);
    } finally {
      state.action = null;
      renderStatus();
      renderCountries();
    }
  }

  async function disconnect() {
    if (state.action) return;
    state.action = "disconnecting";
    showError("");
    renderStatus();
    try {
      state.status = await api("/api/disconnect", {
        method: "POST",
        body: JSON.stringify({ async: true }),
      });
      renderStatus();
      await reconcileStatus("", false);
    } catch (err) {
      await reconcileStatus(err.message, false);
    } finally {
      state.action = null;
      renderStatus();
      renderCountries();
    }
  }

  async function rotate() {
    if (state.action) return;
    state.action = "rotating";
    showError("");
    renderStatus();
    try {
      const res = await api("/api/rotate", { method: "POST", body: "{}" });
      state.status = res;
      if (res.error) showError(res.error);
    } catch (err) {
      await reconcileStatus(err.message, true);
    } finally {
      state.action = null;
      renderStatus();
    }
  }

  async function pollStatus() {
    try {
      state.status = await api("/api/status");
      renderStatus();
    } catch (_) {}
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
    } catch (err) {
      showError(err.message);
    }
  }

  async function loadWireGuardConfig(endpointHost = "") {
    $("qrBox").innerHTML = '<div class="empty-msg">Generating QR code...</div>';
    try {
      const qs = endpointHost ? "?endpoint=" + encodeURIComponent(endpointHost) : "";
      const res = await api("/api/wireguard/config" + qs);
      state.wgConfigText = res.config || "";
      state.wgEndpoint = res.endpoint || "";
      $("customEndpointInput").value = res.endpoint || "";
      $("downloadConfBtn").href = "/api/wireguard/config?download=1" +
        (endpointHost ? "&endpoint=" + encodeURIComponent(endpointHost) : "");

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
      $("qrBox").innerHTML = `<div class="empty-msg">${err.message}</div>`;
    }
  }

  $("powerBtn").onclick = () => {
    if (state.status.running) disconnect();
    else connectCountry(state.selectedCountry);
  };
  $("rotateBtn").onclick = rotate;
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

  async function loadTailscaleStatus() {
    try {
      const ts = await api("/api/tailscale/status");
      renderTailscale(ts);
    } catch (err) {
      $("tsLiveBanner").textContent = err.message;
    }
  }

  function switchSetupTab(tab) {
    const isTs = tab === "tailscale";
    $("tabTailscale").className = "tab-btn" + (isTs ? " active" : "");
    $("tabWireguard").className = "tab-btn" + (!isTs ? " active" : "");
    $("panelTailscale").hidden = !isTs;
    $("panelWireguard").hidden = isTs;
    if (isTs) loadTailscaleStatus();
    else loadWireGuardConfig();
  }

  function openSetup() {
    $("setupModal").hidden = false;
    switchSetupTab("tailscale");
  }
  $("setupBtn").onclick = openSetup;
  $("footerSetupBtn").onclick = openSetup;
  $("wgPill").onclick = openSetup;
  $("deviceNotice").onclick = openSetup;
  $("tabTailscale").onclick = () => switchSetupTab("tailscale");
  $("tabWireguard").onclick = () => switchSetupTab("wireguard");
  $("tsRefreshBtn").onclick = loadTailscaleStatus;
  $("tsConnectBtn").onclick = async () => {
    $("tsConnectBtn").disabled = true;
    $("tsConnectBtn").textContent = "Starting...";
    try {
      const ts = await api("/api/tailscale/up", { method: "POST", body: "{}" });
      renderTailscale(ts);
    } catch (err) {
      $("tsLiveBanner").textContent = err.message;
    } finally {
      $("tsConnectBtn").disabled = false;
    }
  };
  $("closeSetupBtn").onclick = () => { $("setupModal").hidden = true; };
  $("setupModal").onclick = (e) => {
    if (e.target === $("setupModal")) $("setupModal").hidden = true;
  };
  $("applyEndpointBtn").onclick = () => loadWireGuardConfig($("customEndpointInput").value.trim());
  $("copyConfBtn").onclick = async () => {
    if (!state.wgConfigText) return;
    try {
      await navigator.clipboard.writeText(state.wgConfigText);
      $("copyConfBtn").textContent = "Copied!";
      setTimeout(() => { $("copyConfBtn").textContent = "Copy Config"; }, 1400);
    } catch (_) {}
  };

  loadAll();
  setInterval(pollStatus, 2000);
})();
