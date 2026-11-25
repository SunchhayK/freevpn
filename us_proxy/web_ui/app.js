(() => {
  const state = {
    status: {},
    providers: [],
    countries: [],
    serversByCountry: {},
    selectedCountry: localStorage.getItem("freevpn_country") || "US",
    selectedProvider: "all",
    expandedCountry: null,
    search: "",
    busy: false,
    favorites: new Set(JSON.parse(localStorage.getItem("freevpn_favs") || "[]")),
    lastBytesIn: null,
    lastBytesOut: null,
    lastSampleAt: null,
    samples: [],
    wgConfigText: "",
    wgEndpoint: "",
  };

  const $ = (id) => document.getElementById(id);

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
      headers: { "Content-Type": "application/json" },
      ...options,
    });
    const data = await res.json();
    if (!res.ok && !data.error) throw new Error("Request failed: " + res.status);
    return data;
  }

  function showError(msg) {
    if (!msg) {
      $("errorBanner").hidden = true;
      return;
    }
    $("errorText").textContent = msg;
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
    const busy = state.busy || Boolean(st.connecting);
    const code = (running && st.country) ? st.country : state.selectedCountry;
    const countryObj = state.countries.find((c) => c.code === code);
    const countryName = (running && st.country_name) || (countryObj && countryObj.name) || code;

    $("brandIcon").className = "brand-icon " + (busy ? "busy" : running ? "connected" : "");
    $("statusPill").className = "status-pill " + (busy ? "busy" : running ? "connected" : "");
    $("statusText").textContent = busy ? "Connecting..." : running ? "Protected" : "Unprotected";

    $("powerBtn").className = "power-btn " + (busy ? "busy" : running ? "connected" : "");
    $("powerBtn").disabled = busy;
    $("powerBtn").querySelector(".power-icon").style.display = busy ? "none" : "block";
    $("powerSpinner").hidden = !busy;

    $("activeFlag").textContent = flagOf(code);
    $("activeCountry").textContent = countryName;
    $("activeProvider").textContent = running
      ? (st.provider_name || st.provider || "VPN")
      : (state.selectedProvider === "all" ? "Auto" : state.selectedProvider);

    if (running) {
      const subParts = [st.city, st.hostname].filter(Boolean);
      $("activeSubtitle").textContent = subParts.join(" · ") || st.server || "Connected";
    } else if (countryObj) {
      const ping = countryObj.best_ping_ms ? ` · ${countryObj.best_ping_ms} ms` : "";
      $("activeSubtitle").textContent = `${countryObj.servers} servers available${ping}`;
    } else {
      $("activeSubtitle").textContent = "Ready to connect";
    }

    $("ipLabel").textContent = running ? "Public IP" : "Status";
    $("ipValue").textContent = running ? (st.ip || "Verifying...") : "Not connected";
    $("copyIpBtn").hidden = !(running && st.ip);
    $("rotateBtn").hidden = !running;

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
      $("pingPill").textContent = st.ping_ms ? `${st.ping_ms} ms` : "-- ms";
    } else {
      state.lastSampleAt = null;
      state.samples = [];
      $("downRate").textContent = "0 B/s";
      $("upRate").textContent = "0 B/s";
      $("totalsPill").textContent = "↓ 0 B / ↑ 0 B";
      $("pingPill").textContent = "-- ms";
      drawSparkline();
    }

    const ks = st.killswitch !== false;
    $("killSwitchToggle").checked = ks;
    $("ksPill").textContent = ks ? "Kill Switch ON" : "Kill Switch OFF";
    $("ksPill").className = "pill" + (ks ? " ok" : "");

    const wgConnected = Boolean(st.wg_peer_connected);
    $("wgPill").textContent = wgConnected ? "iPhone Tunnel ON" : (st.wg_ready ? "WireGuard Ready" : "WireGuard Off");
    $("wgPill").className = "pill" + (wgConnected ? " ok" : "");

    if (st.error) showError(st.error);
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
        (c.providers || []).some((p) => p.toLowerCase().includes(q))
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
          .map((p) => `<span class="mini-tag ${p}">${p}</span>`)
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

  async function connectCountry(code, provider = null, serverId = null) {
    if (state.busy) return;
    state.selectedCountry = code;
    localStorage.setItem("freevpn_country", code);
    state.busy = true;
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
      showError(err.message);
    } finally {
      state.busy = false;
      renderStatus();
      renderCountries();
    }
  }

  async function disconnect() {
    if (state.busy) return;
    state.busy = true;
    showError("");
    renderStatus();
    try {
      state.status = await api("/api/disconnect", { method: "POST", body: "{}" });
    } catch (err) {
      showError(err.message);
    } finally {
      state.busy = false;
      renderStatus();
      renderCountries();
    }
  }

  async function rotate() {
    if (state.busy) return;
    state.busy = true;
    showError("");
    renderStatus();
    try {
      const res = await api("/api/rotate", { method: "POST", body: "{}" });
      state.status = res;
      if (res.error) showError(res.error);
    } catch (err) {
      showError(err.message);
    } finally {
      state.busy = false;
      renderStatus();
    }
  }

  async function pollStatus() {
    if (state.busy) return;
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
        btn.className = "chip-btn";
        btn.textContent = `${p.label}`;
        btn.onclick = () => loadWireGuardConfig(p.host);
        presets.appendChild(btn);
      });

      if (res.qr_svg) {
        $("qrBox").innerHTML = res.qr_svg;
      } else {
        $("qrBox").innerHTML = '<div class="empty-msg">Endpoint too long for QR — use Download .conf below.</div>';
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

  function openSetup() {
    $("setupModal").hidden = false;
    loadWireGuardConfig();
  }
  $("setupBtn").onclick = openSetup;
  $("footerSetupBtn").onclick = openSetup;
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
