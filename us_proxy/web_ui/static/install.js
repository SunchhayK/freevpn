// /install: the page Phone Setup opens to hand the Apple Network Relay
// profile to iOS or macOS.
//
// The profile downloads in a hidden iframe instead of a top-level navigation,
// so this page stays on screen behind iOS's "Allow" and "Profile Downloaded"
// prompts. When the person comes back from Settings, the page returns to
// /setup, where FreeVPN checks this device's egress IP.
//
// The profile path (?p=) carries the long-lived profile key, so the page moves
// it into this tab's sessionStorage and drops it from the address bar before
// Safari files the URL in its history.
(() => {
  const PENDING_MS = 8 * 60 * 1000; // iOS drops a downloaded profile after 8 minutes
  const STORE_KEY = "freevpn_relay_dl"; // app.js reads it to resume the countdown
  const RETURN_AFTER_MS = 1500; // hidden this long = the person went to Settings
  const PROFILE_PATH = /^\/api\/relay\/apple\.mobileconfig(\?[^#\s]*)?$/;
  const PROFILE_STORE = "freevpn_relay_profile"; // sessionStorage: reloads and Download again

  const I18N = window.FreeVPNI18n || { t: (k) => k, apply() {} };
  const t = (key, vars) => I18N.t(key, vars);
  const $ = (id) => document.getElementById(id);

  const params = new URLSearchParams(window.location.search);
  const isMac = params.get("os") === "macos";
  const profile = takeProfile();
  const valid = PROFILE_PATH.test(profile);

  let startedAt = 0;
  let timer = null;
  let hiddenAt = 0;
  let checking = false;

  function takeProfile() {
    const fromUrl = params.get("p");
    if (fromUrl === null) {
      try {
        return sessionStorage.getItem(PROFILE_STORE) || "";
      } catch (_) {
        return "";
      }
    }
    if (PROFILE_PATH.test(fromUrl)) {
      try {
        sessionStorage.setItem(PROFILE_STORE, fromUrl);
      } catch (_) {}
    }
    const os = params.get("os");
    try {
      history.replaceState(null, "", "/install" + (os ? "?os=" + encodeURIComponent(os) : ""));
    } catch (_) {}
    return fromUrl;
  }

  function setStatus(key, tone) {
    $("installStatusText").textContent = t(key);
    $("installStatus").dataset.tone = tone || "";
  }

  function remember(at) {
    try {
      localStorage.setItem(STORE_KEY, String(at));
    } catch (_) {}
  }

  function renderExpiry() {
    const el = $("installExpiry");
    if (!startedAt) {
      el.hidden = true;
      return;
    }
    const left = startedAt + PENDING_MS - Date.now();
    el.hidden = false;
    if (left > 0) {
      const secs = Math.ceil(left / 1000);
      el.textContent = t(isMac ? "install.expiresMac" : "install.expires", {
        time: `${Math.floor(secs / 60)}:${String(secs % 60).padStart(2, "0")}`,
      });
    } else {
      el.textContent = t("install.expired");
      setStatus("install.expiredStatus", "warn");
      clearInterval(timer);
      timer = null;
    }
  }

  function stopCountdown() {
    startedAt = 0;
    clearInterval(timer);
    timer = null;
    renderExpiry();
  }

  // The hidden frame cannot report a failed download, so ask first. The
  // gateway has no HEAD handler; a GET of the few-KB profile does the job.
  async function profileAnswers(src) {
    try {
      const res = await fetch(src, { cache: "no-store", credentials: "same-origin" });
      return res.status === 200;
    } catch (_) {
      return false;
    }
  }

  async function download() {
    if (!valid || checking) return;
    checking = true;
    $("installAgainBtn").disabled = true;
    setStatus("install.preparing");
    const sep = profile.includes("?") ? "&" : "?";
    const src = profile + sep + "_=" + Date.now();
    const ok = await profileAnswers(src);
    checking = false;
    $("installAgainBtn").disabled = false;
    if (!ok) {
      stopCountdown();
      setStatus("install.failed", "warn");
      return;
    }
    const old = $("profileFrame");
    if (old) old.remove();
    const frame = document.createElement("iframe");
    frame.id = "profileFrame";
    frame.hidden = true;
    frame.setAttribute("aria-hidden", "true");
    frame.src = src;
    document.body.appendChild(frame);
    startedAt = Date.now();
    remember(startedAt);
    setStatus(isMac ? "install.sentMac" : "install.sent", "ok");
    clearInterval(timer);
    timer = setInterval(renderExpiry, 1000);
    renderExpiry();
  }

  function applyPlatform() {
    if (!isMac) return;
    const swap = [
      ["installTitle", "install.titleMac"],
      ["stepOpen", "install.stepOpenMac"],
      ["stepInstall", "install.stepInstallMac"],
      ["installManage", "install.manageMac"],
    ];
    swap.forEach(([id, key]) => {
      $(id).dataset.i18n = key;
      $(id).textContent = t(key);
    });
    const lead = document.querySelector(".install-lead");
    lead.dataset.i18n = "install.leadMac";
    lead.textContent = t("install.leadMac");
    document.title = t("install.titleMac");
  }

  I18N.apply(document);
  applyPlatform();

  if (!valid) {
    setStatus("install.badLink", "warn");
    $("installAgainBtn").disabled = true;
    $("installDirectLink").parentElement.hidden = true;
  } else {
    $("installDirectLink").href = profile;
    $("installAgainBtn").onclick = download;
    // Short delay so the page paints before iOS shows its prompt.
    setTimeout(download, 400);
  }

  document.addEventListener("visibilitychange", () => {
    if (document.hidden) {
      hiddenAt = Date.now();
      return;
    }
    if (startedAt && hiddenAt && Date.now() - hiddenAt >= RETURN_AFTER_MS) {
      setStatus("install.returning", "ok");
      window.location.replace("/setup");
    }
  });
})();
