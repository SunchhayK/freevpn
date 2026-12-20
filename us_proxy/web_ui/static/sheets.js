// Tools sheets for the phone PWA: Devices, History & Usage, Diagnostics,
// Settings, keyboard shortcuts, and the service worker / offline banner.
//
// Loads after app.js and drives it through window.FreeVPNApp. Every endpoint
// here is optional: a gateway that answers 404 just hides that feature.
(() => {
  const A = window.FreeVPNApp;
  if (!A) return;
  const I18N = window.FreeVPNI18n || { t: (k) => k, apply() {}, setLang() {}, lang: () => "en", languages: [] };
  const Theme = window.FreeVPNTheme || null;
  const { $, t, escapeHtml, fmtBytes } = A;

  const SLOW_MS = 12000;
  const DEVICE_REFRESH_MS = 5000;
  const ROTATE_CHOICES = [0, 15, 30, 60, 120, 180, 360, 720, 1440];
  const LEAK_LABELS = { ipv4_egress: "IPv4", ipv6_egress: "IPv6", dns_leak: "DNS", webrtc: "WebRTC" };

  const cache = { devices: null, usage: null, history: null, diag: null, leak: null, schedule: null };
  const timers = { devices: null };

  // ---------------------------------------------------------------- helpers

  function isUnauthorized(err) {
    return A.UnauthorizedError && err instanceof A.UnauthorizedError;
  }

  function setError(id, msg) {
    const el = $(id);
    if (!el) return;
    el.textContent = msg || "";
    el.hidden = !msg;
  }

  // Runs fn(); shows err.slow in `slowEl` if it takes longer than SLOW_MS.
  async function withSlowHint(slowElId, fn) {
    const timer = setTimeout(() => setError(slowElId, t("err.slow")), SLOW_MS);
    try {
      return await fn();
    } finally {
      clearTimeout(timer);
    }
  }

  function post(path, body) {
    return A.apiOptional(path, { method: "POST", body: JSON.stringify(body || {}) });
  }

  function relTime(unixSeconds) {
    const secs = Math.round(Date.now() / 1000 - Number(unixSeconds));
    const abs = Math.abs(secs);
    let value = -secs;
    let unit = "second";
    if (abs >= 86400) { value = -Math.round(secs / 86400); unit = "day"; }
    else if (abs >= 3600) { value = -Math.round(secs / 3600); unit = "hour"; }
    else if (abs >= 60) { value = -Math.round(secs / 60); unit = "minute"; }
    try {
      return new Intl.RelativeTimeFormat(I18N.lang(), { numeric: "auto" }).format(value, unit);
    } catch (_) {
      return Math.abs(value) + " " + unit + (Math.abs(value) === 1 ? "" : "s") + " ago";
    }
  }

  function fmtDuration(seconds) {
    const s = Math.max(0, Math.round(Number(seconds) || 0));
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    if (h) return `${h}h ${m}m`;
    if (m) return `${m}m`;
    return `${s % 60}s`;
  }

  function fmtDateTime(unixSeconds) {
    try {
      return new Date(Number(unixSeconds) * 1000).toLocaleString(I18N.lang(), {
        month: "short", day: "numeric", hour: "2-digit", minute: "2-digit",
      });
    } catch (_) {
      return new Date(Number(unixSeconds) * 1000).toLocaleString();
    }
  }

  function fmtDay(iso) {
    const d = new Date(iso + "T00:00:00");
    if (Number.isNaN(d.getTime())) return iso;
    try {
      return d.toLocaleDateString(I18N.lang(), { month: "short", day: "numeric" });
    } catch (_) {
      return iso;
    }
  }

  function countryName(code) {
    const c = (A.state.countries || []).find((x) => x.code === code);
    return c ? c.name : code || "";
  }

  function blobUrl(text, prev) {
    if (prev && prev.startsWith("blob:")) {
      try { URL.revokeObjectURL(prev); } catch (_) {}
    }
    return URL.createObjectURL(new Blob([text], { type: "text/plain" }));
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
  }

  function chip(label, onClick, extra = "") {
    const btn = el("button", "chip-btn" + (extra ? " " + extra : ""), label);
    btn.type = "button";
    btn.onclick = onClick;
    return btn;
  }

  // ---------------------------------------------------------------- devices

  async function loadDevices({ quiet = false } = {}) {
    const list = $("deviceList");
    if (!quiet) list.setAttribute("aria-busy", "true");
    try {
      const res = await A.apiOptional("/api/devices");
      if (res === null) {
        cache.devices = null;
        $("addDeviceForm").hidden = true;
        setError("devicesError", t("dev.unavailable"));
        list.innerHTML = "";
        return;
      }
      if (!res.ok) throw new Error(res.error || "Request failed");
      cache.devices = res.devices || [];
      $("addDeviceForm").hidden = false;
      if (!quiet) setError("devicesError", "");
      renderDevices();
      updateDevicesTile();
    } catch (err) {
      if (!isUnauthorized(err)) setError("devicesError", err.message);
    } finally {
      list.setAttribute("aria-busy", "false");
    }
  }

  function renderDevices() {
    const list = $("deviceList");
    const devices = cache.devices || [];
    // Keep a row that is mid-edit (rename / confirm remove / QR open) intact.
    const busy = list.querySelector("[data-editing='1']");
    if (busy) return;
    list.innerHTML = "";
    if (!devices.length) {
      list.appendChild(el("li", "empty-msg", t("dev.empty")));
      return;
    }
    devices.forEach((dev) => list.appendChild(deviceRow(dev)));
  }

  function deviceRow(dev) {
    const li = el("li", "item device-item" + (dev.online ? " online" : ""));
    li.dataset.id = dev.id;

    const head = el("div", "item-head");
    const dot = el("span", "status-dot " + (dev.online ? "on" : "off"));
    dot.setAttribute("aria-hidden", "true");
    const main = el("div", "item-main");
    const name = el("div", "item-title", dev.name);
    const sub = el("div", "item-sub");
    const seen = dev.last_handshake
      ? t("dev.lastSeen", { time: relTime(dev.last_handshake) })
      : t("dev.never");
    sub.innerHTML =
      `<span class="mono">${escapeHtml(dev.address)}</span>` +
      `<span>${escapeHtml(seen)}</span>` +
      (dev.rx_bytes || dev.tx_bytes
        ? `<span>↓ ${fmtBytes(dev.rx_bytes)} ↑ ${fmtBytes(dev.tx_bytes)}</span>`
        : "");
    main.append(name, sub);
    const badge = el("span", "badge " + (dev.online ? "pass" : "muted"), dev.online ? t("dev.online") : t("dev.offline"));
    head.append(dot, main, badge);

    const actions = el("div", "item-actions");
    const qrBox = el("div", "qr-box small");
    qrBox.hidden = true;
    const qrBtn = chip(t("btn.showQr"), async () => {
      if (!qrBox.hidden) {
        qrBox.hidden = true;
        delete li.dataset.editing;
        return;
      }
      li.dataset.editing = "1";
      qrBox.hidden = false;
      qrBox.innerHTML = `<div class="empty-msg">${escapeHtml(t("list.loading"))}</div>`;
      try {
        const res = await A.apiOptional("/api/devices/config?id=" + encodeURIComponent(dev.id));
        if (!res || !res.ok) throw new Error((res && res.error) || t("err.unavailable"));
        // qr_svg is generated server-side by us_proxy.qr, not user input.
        qrBox.innerHTML = res.qr_svg || `<div class="empty-msg">${escapeHtml(t("err.unavailable"))}</div>`;
      } catch (err) {
        qrBox.innerHTML = `<div class="empty-msg">${escapeHtml(err.message)}</div>`;
      }
    });
    const dl = el("a", "chip-btn", t("btn.download"));
    A.bindDownload(dl, "/api/devices/config?download=1&id=" + encodeURIComponent(dev.id), "freevpn.conf",
      (msg) => setError("devicesError", msg));
    const renameBtn = chip(t("btn.rename"), () => startRename(li, dev));
    actions.append(qrBtn, dl, renameBtn);
    if (dev.id !== "default") {
      actions.append(chip(t("btn.remove"), () => confirmRemove(li, dev), "danger"));
    }

    li.append(head, actions, qrBox);
    return li;
  }

  function startRename(li, dev) {
    li.dataset.editing = "1";
    const form = el("form", "inline-form compact");
    const input = el("input");
    input.type = "text";
    input.maxLength = 32;
    input.value = dev.name;
    input.required = true;
    input.setAttribute("aria-label", t("dev.renamePrompt"));
    const save = el("button", "primary-btn small", t("btn.save"));
    save.type = "submit";
    const cancel = chip(t("btn.cancel"), () => {
      delete li.dataset.editing;
      renderDevices();
    });
    form.append(input, save, cancel);
    form.onsubmit = async (e) => {
      e.preventDefault();
      const name = input.value.trim();
      if (!name) return;
      save.disabled = true;
      try {
        const res = await post("/api/devices/rename", { id: dev.id, name });
        if (!res || !res.ok) throw new Error((res && res.error) || t("err.unavailable"));
        delete li.dataset.editing;
        await loadDevices({ quiet: true });
        A.announce(name);
      } catch (err) {
        if (!isUnauthorized(err)) setError("devicesError", err.message);
        save.disabled = false;
      }
    };
    li.querySelector(".item-actions").replaceWith(form);
    input.focus();
    input.select();
  }

  function confirmRemove(li, dev) {
    li.dataset.editing = "1";
    const row = el("div", "confirm-row");
    row.appendChild(el("span", "", t("dev.removeConfirm", { name: dev.name })));
    const yes = chip(t("btn.remove"), async () => {
      yes.disabled = true;
      try {
        const res = await post("/api/devices/remove", { id: dev.id });
        if (!res || !res.ok) throw new Error((res && res.error) || t("err.unavailable"));
        delete li.dataset.editing;
        await loadDevices({ quiet: true });
      } catch (err) {
        if (!isUnauthorized(err)) setError("devicesError", err.message);
        yes.disabled = false;
      }
    }, "danger");
    const no = chip(t("btn.cancel"), () => {
      delete li.dataset.editing;
      renderDevices();
    });
    row.append(yes, no);
    li.querySelector(".item-actions").replaceWith(row);
    no.focus();
  }

  const newDevice = { config: "", url: "" };

  $("addDeviceForm").onsubmit = async (e) => {
    e.preventDefault();
    const input = $("newDeviceName");
    const name = input.value.trim();
    if (!name) return;
    const btn = $("addDeviceBtn");
    btn.disabled = true;
    setError("devicesError", "");
    try {
      const res = await post("/api/devices", { name });
      if (res === null) throw new Error(t("dev.unavailable"));
      if (!res.ok) throw new Error(res.error || "Request failed");
      const devName = (res.device && res.device.name) || name;
      newDevice.config = res.config || "";
      newDevice.url = blobUrl(newDevice.config, newDevice.url);
      $("newDeviceBanner").textContent = t("dev.newReady", { name: devName });
      $("newDeviceQr").innerHTML = res.qr_svg || "";
      const slug = devName.replace(/[^A-Za-z0-9]+/g, "-").replace(/^-+|-+$/g, "").toLowerCase();
      $("newDeviceDownload").href = newDevice.url;
      $("newDeviceDownload").setAttribute("download", `freevpn-${slug || "device"}.conf`);
      $("newDeviceResult").hidden = false;
      input.value = "";
      A.announce(t("dev.newReady", { name: devName }));
      await loadDevices({ quiet: true });
    } catch (err) {
      if (!isUnauthorized(err)) setError("devicesError", err.message);
    } finally {
      btn.disabled = false;
    }
  };
  $("newDeviceCopy").onclick = () => A.copyText($("newDeviceCopy"), newDevice.config, t("btn.copyConfig"));

  function updateDevicesTile() {
    const tile = $("devicesTile");
    if (cache.devices === null) {
      tile.hidden = true;
      return;
    }
    tile.hidden = false;
    $("devicesTileSub").textContent = t(cache.devices.length === 1 ? "tools.devicesSubOne" : "tools.devicesSub", {
      n: cache.devices.length,
      online: cache.devices.filter((d) => d.online).length,
    });
  }

  function openDevices() {
    $("newDeviceResult").hidden = true;
    A.openSheet("devicesSheet", { focus: "newDeviceName" });
    loadDevices();
    clearInterval(timers.devices);
    timers.devices = setInterval(() => {
      if ($("devicesSheet").hidden || document.hidden) return;
      loadDevices({ quiet: true });
    }, DEVICE_REFRESH_MS);
  }

  // ---------------------------------------------------------------- history & usage

  async function loadHistory() {
    setError("historyError", "");
    try {
      const [usage, history] = await withSlowHint("historyError", () =>
        Promise.all([
          A.apiOptional("/api/usage?days=30").catch((err) => ({ ok: false, error: err.message, _err: err })),
          A.apiOptional("/api/history?limit=50").catch((err) => ({ ok: false, error: err.message, _err: err })),
        ])
      );
      if (usage && usage._err && isUnauthorized(usage._err)) return;
      cache.usage = usage && usage.ok ? usage : null;
      cache.history = history && history.ok ? history : null;
      $("usageSection").hidden = !cache.usage;
      $("historySection").hidden = !cache.history;
      if (usage === null && history === null) {
        setError("historyError", t("err.unavailable"));
      } else {
        const failed = [usage, history].find((r) => r && !r.ok);
        setError("historyError", failed ? failed.error : "");
      }
      renderUsage();
      renderHistory();
      updateHistoryTile();
    } catch (err) {
      if (!isUnauthorized(err)) setError("historyError", err.message);
    }
  }

  function renderUsage() {
    const u = cache.usage;
    if (!u) return;
    const sum = (x) => (x ? (Number(x.rx) || 0) + (Number(x.tx) || 0) : 0);
    $("usageToday").textContent = fmtBytes(sum(u.today));
    $("usageMonth").textContent = fmtBytes(sum(u.month));

    const chart = $("usageChart");
    const days = Array.isArray(u.by_day) ? u.by_day : [];
    chart.innerHTML = "";
    chart.setAttribute("role", "img");
    const total = days.reduce((acc, d) => acc + sum(d), 0);
    chart.setAttribute(
      "aria-label",
      t("hist.chartLabel") + ": " + fmtBytes(total)
    );
    if (!days.length || !total) {
      chart.classList.add("empty");
      chart.appendChild(el("div", "empty-msg", t("hist.noUsage")));
      return;
    }
    chart.classList.remove("empty");
    const max = Math.max(...days.map(sum), 1);
    const bars = el("div", "usage-bars");
    days.forEach((d) => {
      const rx = Number(d.rx) || 0;
      const tx = Number(d.tx) || 0;
      const bar = el("div", "usage-bar");
      const tip = `${fmtDay(d.date)}: ↓ ${fmtBytes(rx)} · ↑ ${fmtBytes(tx)}`;
      bar.dataset.tip = tip;
      bar.title = tip;
      const stack = el("div", "usage-stack");
      stack.style.height = Math.max(rx + tx ? 3 : 0, ((rx + tx) / max) * 100) + "%";
      const down = el("span", "seg down");
      down.style.flexGrow = String(rx || 0);
      const up = el("span", "seg up");
      up.style.flexGrow = String(tx || 0);
      stack.append(up, down);
      bar.appendChild(stack);
      bars.appendChild(bar);
    });
    const axis = el("div", "usage-axis");
    axis.setAttribute("aria-hidden", "true");
    const mid = days[Math.floor(days.length / 2)];
    axis.append(
      el("span", "", fmtDay(days[0].date)),
      el("span", "", mid ? fmtDay(mid.date) : ""),
      el("span", "", fmtDay(days[days.length - 1].date))
    );
    const peak = el("div", "usage-peak", fmtBytes(max));
    peak.setAttribute("aria-hidden", "true");
    chart.append(peak, bars, axis);
  }

  function renderHistory() {
    const h = cache.history;
    if (!h) return;
    const totals = h.totals || {};
    $("historyTotals").textContent = t("hist.totals", {
      n: totals.sessions || 0,
      duration: fmtDuration(totals.duration_s),
      bytes: fmtBytes((Number(totals.rx_bytes) || 0) + (Number(totals.tx_bytes) || 0)),
    });
    const list = $("historyList");
    list.innerHTML = "";
    const sessions = h.sessions || [];
    $("clearHistoryBtn").disabled = !sessions.some((s) => s.ended_at);
    if (!sessions.length) {
      list.appendChild(el("li", "empty-msg", t("hist.empty")));
      return;
    }
    sessions.forEach((s) => {
      const li = el("li", "item history-item" + (s.ended_at ? "" : " active"));
      const head = el("div", "item-head");
      const flag = el("span", "flag", A.flagOf(s.country));
      flag.setAttribute("aria-hidden", "true");
      const main = el("div", "item-main");
      const place = A.places ? A.places.serverPlace(s) : (s.city || "");
      const title = el("div", "item-title", place ? `${place} · ${countryName(s.country)}` : countryName(s.country));
      const sub = el("div", "item-sub");
      const bits = [
        s.provider ? A.providerLabel(s.provider) : "",
        s.started_at ? fmtDateTime(s.started_at) : "",
        fmtDuration(s.duration_s),
        `↓ ${fmtBytes(s.rx_bytes)} ↑ ${fmtBytes(s.tx_bytes)}`,
      ].filter(Boolean);
      sub.innerHTML = bits.map((b) => `<span>${escapeHtml(b)}</span>`).join("");
      main.append(title, sub);
      head.append(flag, main);
      if (!s.ended_at) head.appendChild(el("span", "badge pass", t("hist.active")));
      else if (s.end_reason && s.end_reason !== "disconnect") head.appendChild(el("span", "badge muted", s.end_reason));
      li.appendChild(head);
      list.appendChild(li);
    });
  }

  function updateHistoryTile() {
    const tile = $("historyTile");
    if (!cache.usage && !cache.history) return;
    tile.hidden = false;
    const today = cache.usage ? cache.usage.today : null;
    const bytes = today ? (Number(today.rx) || 0) + (Number(today.tx) || 0) : 0;
    $("historyTileSub").textContent = t("tools.historySub", { bytes: fmtBytes(bytes) });
  }

  function showClearConfirm(show) {
    $("clearHistoryConfirm").hidden = !show;
    $("clearHistoryBtn").hidden = show;
    (show ? $("clearHistoryNo") : $("clearHistoryBtn")).focus();
  }
  $("clearHistoryBtn").onclick = () => showClearConfirm(true);
  $("clearHistoryNo").onclick = () => showClearConfirm(false);
  $("clearHistoryYes").onclick = async () => {
    $("clearHistoryYes").disabled = true;
    try {
      const res = await post("/api/history/clear", {});
      if (!res || !res.ok) throw new Error((res && res.error) || t("err.unavailable"));
      showClearConfirm(false);
      await loadHistory();
    } catch (err) {
      if (!isUnauthorized(err)) setError("historyError", err.message);
    } finally {
      $("clearHistoryYes").disabled = false;
    }
  };

  function openHistory() {
    $("clearHistoryConfirm").hidden = true;
    $("clearHistoryBtn").hidden = false;
    A.openSheet("historySheet");
    loadHistory();
  }

  // ---------------------------------------------------------------- diagnostics

  function statusClass(status) {
    return status === "pass" || status === "warn" || status === "fail" ? status : "fail";
  }

  function checkItem(check, label) {
    const status = statusClass(check.status);
    const li = el("li", "item diag-item " + status);
    const head = el("div", "item-head");
    head.appendChild(el("span", "badge " + status, t("diag." + status)));
    const main = el("div", "item-main");
    main.appendChild(el("div", "item-title", label || check.label || check.id));
    if (check.detail) main.appendChild(el("div", "item-sub", check.detail));
    if (check.hint && status !== "pass") main.appendChild(el("div", "item-hint", check.hint));
    head.appendChild(main);
    li.appendChild(head);
    return li;
  }

  async function runDiagnostics() {
    const list = $("diagList");
    const btn = $("diagRefreshBtn");
    btn.disabled = true;
    list.setAttribute("aria-busy", "true");
    list.innerHTML = `<li class="empty-msg">${escapeHtml(t("diag.running"))}</li>`;
    setError("diagError", "");
    try {
      const res = await withSlowHint("diagError", () => A.apiOptional("/api/diagnostics"));
      if (res === null) {
        cache.diag = null;
        list.innerHTML = "";
        btn.hidden = true;
        setError("diagError", t("err.unavailable"));
        return;
      }
      btn.hidden = false;
      setError("diagError", res.error && !Array.isArray(res.checks) ? res.error : "");
      cache.diag = res;
      renderDiagnostics();
    } catch (err) {
      list.innerHTML = "";
      if (!isUnauthorized(err)) setError("diagError", err.message);
    } finally {
      btn.disabled = false;
      list.setAttribute("aria-busy", "false");
    }
  }

  function renderDiagnostics() {
    const list = $("diagList");
    if (!cache.diag) return;
    const checks = Array.isArray(cache.diag.checks) ? cache.diag.checks : [];
    list.innerHTML = "";
    if (!checks.length) {
      list.appendChild(el("li", "empty-msg", t("diag.empty")));
      return;
    }
    checks.forEach((c) => list.appendChild(checkItem(c)));
  }

  async function runLeakTest() {
    const btn = $("leakTestBtn");
    const box = $("leakResult");
    btn.disabled = true;
    btn.textContent = t("diag.running");
    box.hidden = false;
    box.className = "leak-result pending";
    box.innerHTML = `<div class="empty-msg">${escapeHtml(t("diag.running"))}</div>`;
    try {
      const res = await withSlowHint("diagError", () => post("/api/leaktest", {}));
      if (res === null) {
        cache.leak = null;
        box.className = "leak-result";
        box.innerHTML = `<div class="empty-msg">${escapeHtml(t("err.unavailable"))}</div>`;
        btn.hidden = true;
        return;
      }
      cache.leak = res;
      renderLeak();
      A.announce(t("diag.leakResult"));
    } catch (err) {
      box.hidden = true;
      if (!isUnauthorized(err)) setError("diagError", err.message);
    } finally {
      btn.disabled = false;
      btn.textContent = t("diag.leak");
    }
  }

  function renderLeak() {
    const res = cache.leak;
    const box = $("leakResult");
    if (!res) return;
    const checks = Array.isArray(res.checks) ? res.checks : [];
    const worst = checks.some((c) => c.status === "fail")
      ? "fail"
      : checks.some((c) => c.status === "warn") ? "warn" : "pass";
    box.className = "leak-result " + worst;
    box.innerHTML = "";
    const head = el("div", "leak-head");
    head.appendChild(el("span", "badge " + worst, t("diag." + worst)));
    head.appendChild(el("strong", "", worst === "fail" ? t("diag.leakBad") : t("diag.leakOk")));
    box.appendChild(head);
    if (!checks.length) {
      box.appendChild(el("div", "item-sub", res.error || t("diag.empty")));
      return;
    }
    const list = el("ul", "item-list leak-list");
    checks.forEach((c) => list.appendChild(checkItem(c, LEAK_LABELS[c.id] || c.label)));
    box.appendChild(list);
  }

  $("diagRefreshBtn").onclick = runDiagnostics;
  $("leakTestBtn").onclick = runLeakTest;

  function openDiagnostics() {
    A.openSheet("diagSheet", { focus: "leakTestBtn" });
    if (!cache.diag) runDiagnostics();
  }

  // ---------------------------------------------------------------- settings

  function syncThemeRadios() {
    const pref = Theme ? Theme.get() : "system";
    document.querySelectorAll('#themeChoice input[name="theme"]').forEach((input) => {
      input.checked = input.value === pref;
    });
  }
  document.querySelectorAll('#themeChoice input[name="theme"]').forEach((input) => {
    input.addEventListener("change", () => {
      if (input.checked && Theme) Theme.set(input.value);
    });
  });
  document.addEventListener("freevpn:themechange", syncThemeRadios);
  if (!Theme) $("themeChoice").closest("fieldset").hidden = true;

  function fillLanguages() {
    const select = $("langSelect");
    const langs = I18N.languages && I18N.languages.length ? I18N.languages : [{ code: "en", name: "English" }];
    select.innerHTML = langs
      .map((l) => `<option value="${escapeHtml(l.code)}">${escapeHtml(l.name || l.code)}</option>`)
      .join("");
    select.value = I18N.lang();
  }
  $("langSelect").onchange = (e) => I18N.setLang(e.target.value);

  function rotateLabel(minutes) {
    if (!minutes) return t("set.off");
    if (minutes % 60 === 0) return t("set.everyHour", { n: minutes / 60 });
    return t("set.everyMin", { n: minutes });
  }

  function fillScheduleSelects(sched) {
    const rot = $("autoRotateSelect");
    const current = Number(sched.auto_rotate_minutes) || 0;
    const choices = ROTATE_CHOICES.includes(current) ? ROTATE_CHOICES : [...ROTATE_CHOICES, current].sort((a, b) => a - b);
    rot.innerHTML = choices.map((m) => `<option value="${m}">${escapeHtml(rotateLabel(m))}</option>`).join("");
    rot.value = String(current);

    const ac = sched.auto_connect || {};
    const countries = A.state.countries || [];
    const cSel = $("autoConnectCountry");
    const codes = countries.map((c) => c.code);
    const wantCountry = ac.country || "US";
    const opts = countries.map((c) => `<option value="${escapeHtml(c.code)}">${escapeHtml(A.flagOf(c.code) + " " + c.name)}</option>`);
    if (!codes.includes(wantCountry)) opts.unshift(`<option value="${escapeHtml(wantCountry)}">${escapeHtml(wantCountry)}</option>`);
    cSel.innerHTML = opts.join("");
    cSel.value = wantCountry;

    const pSel = $("autoConnectProvider");
    const provs = A.state.providers || [];
    pSel.innerHTML =
      `<option value="">${escapeHtml(t("prov.autoAll"))}</option>` +
      provs.map((p) => `<option value="${escapeHtml(p.id)}">${escapeHtml(p.name || A.providerLabel(p.id))}</option>`).join("");
    pSel.value = ac.provider && provs.some((p) => p.id === ac.provider) ? ac.provider : "";
  }

  function syncScheduleGroups() {
    [["autoConnectToggle", "autoConnectFields"], ["quietToggle", "quietFields"]].forEach(([toggle, group]) => {
      const on = $(toggle).checked;
      const box = $(group);
      box.classList.toggle("is-disabled", !on);
      box.querySelectorAll("input, select").forEach((input) => { input.disabled = !on; });
    });
  }
  $("autoConnectToggle").onchange = syncScheduleGroups;
  $("quietToggle").onchange = syncScheduleGroups;

  function applySchedule(sched) {
    cache.schedule = sched;
    fillScheduleSelects(sched);
    const ac = sched.auto_connect || {};
    const qh = sched.quiet_hours || {};
    $("autoConnectToggle").checked = Boolean(ac.enabled);
    // Older gateways have no phone auto-connect; hide the toggle there.
    const phoneAc = $("phoneAutoConnectToggle");
    phoneAc.closest(".field-row").hidden = !("auto_connect_on_client" in sched);
    phoneAc.checked = sched.auto_connect_on_client !== false;
    $("quietToggle").checked = Boolean(qh.enabled);
    $("quietStart").value = qh.start || "23:00";
    $("quietEnd").value = qh.end || "07:00";
    syncScheduleGroups();
  }

  async function loadSchedule() {
    try {
      const res = await A.apiOptional("/api/schedule");
      if (res === null || !res.ok) {
        $("scheduleForm").hidden = true;
        return;
      }
      $("scheduleForm").hidden = false;
      $("scheduleStatus").textContent = "";
      applySchedule(res);
    } catch (_) {
      $("scheduleForm").hidden = true;
    }
  }

  $("scheduleForm").onsubmit = async (e) => {
    e.preventDefault();
    const btn = $("saveScheduleBtn");
    const status = $("scheduleStatus");
    btn.disabled = true;
    status.classList.remove("error");
    status.textContent = "";
    const body = {
      auto_rotate_minutes: Number($("autoRotateSelect").value) || 0,
      auto_connect: {
        enabled: $("autoConnectToggle").checked,
        country: $("autoConnectCountry").value || "US",
        provider: $("autoConnectProvider").value || null,
      },
      quiet_hours: {
        enabled: $("quietToggle").checked,
        start: $("quietStart").value || "23:00",
        end: $("quietEnd").value || "07:00",
      },
    };
    if (cache.schedule && "auto_connect_on_client" in cache.schedule) {
      body.auto_connect_on_client = $("phoneAutoConnectToggle").checked;
    }
    try {
      const res = await post("/api/schedule", body);
      if (!res || !res.ok) throw new Error((res && res.error) || t("err.unavailable"));
      applySchedule(res);
      status.textContent = t("set.saved");
      A.announce(t("set.saved"));
    } catch (err) {
      if (!isUnauthorized(err)) {
        status.classList.add("error");
        status.textContent = err.message;
      }
    } finally {
      btn.disabled = false;
    }
  };

  async function loadVersion() {
    const out = $("appVersion");
    const badge = $("footerVersion");
    const applyVersion = (version) => {
      out.dataset.version = version;
      out.textContent = t("set.version", { v: version });
      out.hidden = false;
      if (badge) {
        badge.dataset.version = version;
        badge.textContent = "v" + version;
        badge.hidden = false;
      }
    };
    if (out.dataset.version) {
      applyVersion(out.dataset.version);
      return;
    }
    let version = "";
    try {
      const res = await A.apiOptional("/api/version");
      version = (res && res.version) || "";
    } catch (_) {}
    if (!version) return;
    applyVersion(version);
  }

  // ---------------------------------------------------------------- 1-tap phone shortcuts

  // Same actions as the manifest shortcuts; they reuse the token saved on this
  // device, so they work from the Home Screen app, iOS Shortcuts or a bookmark.
  // Action URLs carry this install's nonce (?n=), which is what lets them run
  // without the confirmation any other link gets.
  const PHONE_SHORTCUTS = [
    ["sc.toggle", "/?action=toggle"],
    ["sc.connectUs", "/?action=connect&country=US"],
    ["sc.rotate", "/?action=rotate"],
    ["sc.disconnect", "/?action=disconnect"],
    ["sc.setup", "/setup"],
  ];

  function renderShortcuts() {
    const list = $("shortcutUrlList");
    list.innerHTML = "";
    PHONE_SHORTCUTS.forEach(([key, path]) => {
      const signed = path.includes("?action=") ? path + "&n=" + encodeURIComponent(A.shortcutNonce()) : path;
      const url = window.location.origin + signed;
      const li = el("li", "shortcut-url");
      const main = el("div", "item-main");
      main.append(el("div", "item-title", t(key)), el("div", "item-sub mono", url));
      const copy = chip(t("btn.copy"), () => A.copyText(copy, url, t("btn.copy")));
      copy.setAttribute("aria-label", t("btn.copy") + ": " + t(key));
      li.append(main, copy);
      list.appendChild(li);
    });
  }

  // ---------------------------------------------------------------- gateway access

  // The paired token is the gateway's admin credential. "Forget" drops it (and
  // what this device cached about the gateway); "Rotate" replaces it on the
  // gateway, so every other paired device must pair again.
  const GATEWAY_KEYS = ["freevpn_token", "freevpn_phone_linked", "freevpn_tunnel_origin", "freevpn_favs_synced",
                        "freevpn_shortcut_nonce"];

  function setAccessStatus(msg, isError = false) {
    const out = $("accessStatus");
    out.textContent = msg || "";
    out.classList.toggle("error", Boolean(isError));
  }

  function forgetGateway() {
    if (!window.confirm(t("access.forgetConfirm"))) return;
    GATEWAY_KEYS.forEach((key) => A.writeStore(key, ""));
    A.state.token = "";
    A.state.phoneEverLinked = false;
    window.location.replace("/");
  }

  async function rotateToken() {
    if (!A.state.token) {
      setAccessStatus(t("access.noToken"), true);
      return;
    }
    if (!window.confirm(t("access.rotateConfirm"))) return;
    const btn = $("rotateTokenBtn");
    btn.disabled = true;
    setAccessStatus("");
    try {
      const res = await post("/api/token/rotate", {});
      if (res === null) throw new Error(t("err.unavailable"));
      if (!res.ok || !res.token) throw new Error(res.error || t("err.unavailable"));
      A.state.token = res.token;
      A.writeStore("freevpn_token", res.token);
      setAccessStatus(t("access.rotated"));
      A.announce(t("access.rotated"));
    } catch (err) {
      if (!isUnauthorized(err)) setAccessStatus(err.message, true);
    } finally {
      btn.disabled = false;
    }
  }
  $("forgetGatewayBtn").onclick = forgetGateway;
  $("rotateTokenBtn").onclick = rotateToken;

  function renderAccess() {
    const paired = Boolean(A.state.token);
    $("rotateTokenBtn").hidden = !paired;
    $("forgetGatewayBtn").hidden = !paired;
    setAccessStatus(paired ? "" : t("access.open"));
  }

  function openSettings() {
    syncThemeRadios();
    fillLanguages();
    renderShortcuts();
    renderAccess();
    A.openSheet("settingsSheet");
    loadSchedule();
    loadVersion();
  }

  $("openHelpBtn").onclick = () => A.openSheet("helpSheet");

  // ---------------------------------------------------------------- language changes

  document.addEventListener("freevpn:langchange", () => {
    A.rerender();
    fillLanguages();
    updateDevicesTile();
    updateHistoryTile();
    if (!$("devicesSheet").hidden) renderDevices();
    if (!$("historySheet").hidden) { renderUsage(); renderHistory(); }
    if (!$("diagSheet").hidden) { renderDiagnostics(); renderLeak(); }
    if (cache.schedule && !$("scheduleForm").hidden) {
      const keep = {
        rot: $("autoRotateSelect").value,
        country: $("autoConnectCountry").value,
        provider: $("autoConnectProvider").value,
      };
      fillScheduleSelects(cache.schedule);
      $("autoRotateSelect").value = keep.rot;
      $("autoConnectCountry").value = keep.country;
      $("autoConnectProvider").value = keep.provider;
    }
    if ($("appVersion").dataset.version) loadVersion();
    if (!$("settingsSheet").hidden) renderShortcuts();
    if (A.renderNetBanner) A.renderNetBanner();
  });

  // ---------------------------------------------------------------- entry points

  $("devicesTile").onclick = openDevices;
  $("historyTile").onclick = openHistory;
  $("diagTile").onclick = openDiagnostics;
  $("settingsTile").onclick = openSettings;
  $("settingsBtn").onclick = openSettings;
  $("footerVersion").onclick = openSettings;
  $("diagTile").hidden = false;

  document.addEventListener("freevpn:sheetclose", (e) => {
    if (e.detail && e.detail.id === "devicesSheet") clearInterval(timers.devices);
  });

  // Fill the tool tile subtitles without opening anything.
  async function primeTiles() {
    try {
      const res = await A.apiOptional("/api/devices");
      cache.devices = res && res.ok ? res.devices || [] : null;
      updateDevicesTile();
    } catch (_) {}
    try {
      const res = await A.apiOptional("/api/usage?days=1");
      if (res && res.ok) {
        $("historyTile").hidden = false;
        const bytes = (Number(res.today && res.today.rx) || 0) + (Number(res.today && res.today.tx) || 0);
        $("historyTileSub").textContent = t("tools.historySub", { bytes: fmtBytes(bytes) });
      } else if (res === null) {
        const hist = await A.apiOptional("/api/history?limit=1");
        if (hist && hist.ok) $("historyTile").hidden = false;
      }
    } catch (_) {}
  }

  // ---------------------------------------------------------------- keyboard shortcuts

  function isTyping(target) {
    if (!target || !(target instanceof Element)) return false;
    if (target.isContentEditable) return true;
    const tag = target.tagName;
    return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";
  }

  document.addEventListener("keydown", (e) => {
    if (e.defaultPrevented || e.ctrlKey || e.metaKey || e.altKey) return;
    if (e.key === "Escape") {
      const top = A.topSheet();
      if (top && !top.locked) {
        e.preventDefault();
        A.closeSheet(top.id);
      }
      return;
    }
    if (isTyping(e.target)) return;
    const top = A.topSheet();
    if (top && top.locked) return;
    if (e.key === "?") {
      e.preventDefault();
      A.openSheet("helpSheet");
      return;
    }
    if (top) return; // c / r / "/" act on the main screen only.
    if (e.key === "c" || e.key === "C") {
      e.preventDefault();
      A.toggleConnection();
    } else if (e.key === "r" || e.key === "R") {
      if (!$("rotateBtn").hidden && !$("rotateBtn").disabled) {
        e.preventDefault();
        A.rotate();
      }
    } else if (e.key === "/") {
      e.preventDefault();
      const search = $("searchInput");
      search.focus();
      search.select();
    }
  });

  // ---------------------------------------------------------------- offline + service worker

  // app.js owns the banner: it also says when the gateway stops answering.
  function setOffline(offline) {
    if (A.setBrowserOffline) A.setBrowserOffline(offline);
  }
  window.addEventListener("offline", () => setOffline(true));
  window.addEventListener("online", () => {
    setOffline(false);
    A.announce(t("net.online"));
    A.loadAll();
  });
  setOffline(navigator.onLine === false);

  if ("serviceWorker" in navigator && window.isSecureContext) {
    window.addEventListener("load", () => {
      navigator.serviceWorker.register("/sw.js", { scope: "/" }).catch(() => undefined);
    });
  }

  I18N.apply(document);
  // Not at load: a /setup?pair= launch is still claiming its token then, and
  // a tokenless request would open the token dialog over Phone Setup. app.js
  // fires this whenever /api/status answers (boot, unlock, Refresh, online).
  document.addEventListener("freevpn:loaded", () => {
    primeTiles();
    loadVersion();
  });
})();
