// Device egress verification: pure helpers shared by app.js and the tests.
//
// The gateway can only see the IP a request to the gateway itself came from,
// and the PWA host bypasses the phone tunnel on purpose (controls must survive
// country switches). So the gateway never proves that *this* device exits
// through the VPN. External sites do go through the phone's tunnel, so the
// browser asks a public IP echo service and compares the answer with the
// gateway's VPN IP. Nothing here touches the DOM; app.js does the fetching.
(function (root) {
  // CORS-enabled IPv4 echo endpoints, tried in order.
  const ENDPOINTS = [
    { url: "https://ipv4.icanhazip.com/", kind: "text" },
    { url: "https://api4.ipify.org?format=json", kind: "json" },
    { url: "https://ifconfig.me/ip", kind: "text" },
  ];

  const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

  function isIpLiteral(value) {
    const s = String(value === null || value === undefined ? "" : value);
    if (IPV4.test(s)) return true;
    if (s.length < 2 || s.length > 45 || s.indexOf(":") < 0) return false;
    if (!/^[0-9a-fA-F:.]+$/.test(s)) return false;
    const doubles = s.split("::").length - 1;
    if (doubles > 1) return false;
    const groups = s.split(":");
    const last = groups[groups.length - 1];
    const v4tail = last.indexOf(".") >= 0;
    if (v4tail && !IPV4.test(last)) return false;
    const hexGroups = v4tail ? groups.slice(0, -1) : groups;
    for (const g of hexGroups) {
      if (g.length > 4 || (g && !/^[0-9a-fA-F]+$/.test(g))) return false;
    }
    const filled = hexGroups.filter(Boolean).length + (v4tail ? 2 : 0);
    return doubles ? filled < 8 : filled === 8;
  }

  function normalizeIp(value) {
    return String(value === null || value === undefined ? "" : value).trim().toLowerCase();
  }

  // Returns the IP literal an echo endpoint answered with, or "" if the body
  // is anything else (captive portal page, error text, HTML).
  function parseEchoBody(kind, body) {
    let candidate = "";
    if (kind === "json") {
      try {
        const data = typeof body === "string" ? JSON.parse(body) : body;
        candidate = data && typeof data.ip === "string" ? data.ip : "";
      } catch (_) {
        candidate = "";
      }
    } else {
      candidate = String(body === null || body === undefined ? "" : body);
    }
    const ip = normalizeIp(candidate);
    return isIpLiteral(ip) ? ip : "";
  }

  // Protection state of the device running this page.
  //   input.running          gateway VPN is up
  //   input.busy             connecting / disconnecting / rotating
  //   input.clientProtected  /api/status client_protected (true/false/null)
  //   input.gatewayIp        /api/status ip (the VPN exit IP)
  //   input.verify           {status: idle|checking|ok|error, ip, gatewayIp}
  // Result.kind is one of: off, busy, verifying, verified, bypassed, failed.
  // Result.visual is the CSS class: "", busy, connected, warn, error.
  // Only "verified" is ever green.
  function classify(input) {
    const i = input || {};
    const v = i.verify || {};
    const gatewayIp = normalizeIp(i.gatewayIp);
    const make = (kind, visual, extra) =>
      Object.assign({ kind, visual, verified: kind === "verified", bypassed: kind === "bypassed", source: "" }, extra || {});
    if (i.busy) return make("busy", "busy");
    if (!i.running) return make("off", "");
    // The status request itself arrived from the VPN exit IP: direct proof.
    if (i.clientProtected === true) return make("verified", "connected", { source: "server" });
    if (v.status === "ok") {
      const deviceIp = normalizeIp(v.ip);
      if (gatewayIp && deviceIp === gatewayIp) return make("verified", "connected", { source: "browser" });
      // A result measured against an older gateway IP (rotate, country
      // switch) proves nothing about the current one: re-check first.
      if (!gatewayIp || normalizeIp(v.gatewayIp) !== gatewayIp) return make("verifying", "busy");
      return make("bypassed", "warn");
    }
    if (v.status === "error") return make("failed", "error");
    return make("verifying", "busy");
  }

  // "checked just now" / "{n}s ago" / "{n} min ago" as an i18n key + vars.
  function agoParts(checkedAt, now) {
    const secs = Math.max(0, Math.round(((now || Date.now()) - (checkedAt || 0)) / 1000));
    if (!checkedAt || secs < 5) return { key: "verify.justNow", vars: {} };
    if (secs < 90) return { key: "verify.secondsAgo", vars: { n: secs } };
    return { key: "verify.minutesAgo", vars: { n: Math.round(secs / 60) } };
  }

  const api = { ENDPOINTS, isIpLiteral, normalizeIp, parseEchoBody, classify, agoParts };
  root.FreeVPNVerify = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof window !== "undefined" ? window : globalThis);
