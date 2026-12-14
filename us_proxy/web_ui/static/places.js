// City / area labels: pure helpers shared by app.js, sheets.js and the tests.
//
// The gateway reports the verified exit (city, region) and the relay being
// dialed or in use (server_city, server_region). These helpers turn either
// into "Seattle, Washington" text and pick which one the hero should show.
// Nothing here touches the DOM.
(function (root) {
  // Join place names, dropping blanks and repeats ("Singapore, Singapore").
  function formatPlace(...parts) {
    const seen = new Set();
    const out = [];
    parts.forEach((part) => {
      const text = String(part === null || part === undefined ? "" : part).replace(/\s+/g, " ").trim();
      if (!text) return;
      const key = text.toLowerCase();
      if (seen.has(key)) return;
      seen.add(key);
      out.push(text);
    });
    return out.join(", ");
  }

  // "City, Region" of a server row or history session.
  function serverPlace(row) {
    if (!row) return "";
    return row.location || formatPlace(row.city, row.region);
  }

  // Where a status payload says the tunnel goes.
  // { text, source } with source "egress" (verified exit), "server" (the relay
  // being dialed or in use) or "" when nothing is known.
  function statusPlace(st) {
    if (!st) return { text: "", source: "" };
    const running = Boolean(st.running);
    const exitPlace = running ? formatPlace(st.city, st.region) : "";
    if (exitPlace) return { text: exitPlace, source: "egress" };
    const relayPlace = st.server_location || formatPlace(st.server_city, st.server_region);
    if (relayPlace && (running || st.connecting)) return { text: relayPlace, source: "server" };
    return { text: "", source: "" };
  }

  // "Seattle, Miami +2" from a country row's cities list.
  function citiesSummary(cities, limit) {
    const names = (Array.isArray(cities) ? cities : []).map((c) => String(c || "").trim()).filter(Boolean);
    const max = limit || 3;
    if (!names.length) return "";
    const head = names.slice(0, max).join(", ");
    return names.length > max ? `${head} +${names.length - max}` : head;
  }

  const api = { formatPlace, serverPlace, statusPlace, citiesSummary };
  root.FreeVPNPlaces = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof window !== "undefined" ? window : globalThis);
