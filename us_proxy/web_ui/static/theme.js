// Loaded synchronously in <head> so the saved theme applies before first paint.
// "system" follows prefers-color-scheme and updates live when the OS flips.
(() => {
  const KEY = "freevpn_theme";
  const COLORS = { dark: "#0D1117", light: "#F2F5F9" }; // Mac FreeVPNPalette.windowBackground
  const media = window.matchMedia ? window.matchMedia("(prefers-color-scheme: light)") : null;

  function readPref() {
    try {
      const v = localStorage.getItem(KEY);
      return v === "light" || v === "dark" ? v : "system";
    } catch (_) {
      return "system";
    }
  }

  function resolve(pref) {
    if (pref === "light" || pref === "dark") return pref;
    return media && media.matches ? "light" : "dark";
  }

  function apply(pref) {
    const mode = resolve(pref);
    const root = document.documentElement;
    root.dataset.theme = mode;
    root.dataset.themePref = pref;
    root.style.colorScheme = mode;
    document.querySelectorAll('meta[name="theme-color"]').forEach((m) => {
      m.setAttribute("content", COLORS[mode]);
    });
    return mode;
  }

  function set(pref) {
    const clean = pref === "light" || pref === "dark" ? pref : "system";
    try {
      if (clean === "system") localStorage.removeItem(KEY);
      else localStorage.setItem(KEY, clean);
    } catch (_) {}
    const mode = apply(clean);
    document.dispatchEvent(new CustomEvent("freevpn:themechange", { detail: { pref: clean, mode } }));
    return mode;
  }

  if (media) {
    const onChange = () => {
      if (readPref() === "system") set("system");
    };
    if (media.addEventListener) media.addEventListener("change", onChange);
    else if (media.addListener) media.addListener(onChange);
  }

  apply(readPref());
  window.FreeVPNTheme = { get: readPref, set, resolve: () => resolve(readPref()) };
})();
