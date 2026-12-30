"use strict";
/* themes.js — Phase 4 UI themes.
 * A theme is plain JSON: {name, accent, accentDark?, accentInk?, radius,
 * density, fontScale, mode}. Applied through CSS variables (tokens.css)
 * plus data-ui-theme / data-density attributes on <html>. The choice
 * persists in localStorage and, best-effort, the backend prefs endpoint
 * (key "uiTheme"); a backend that rejects the key never blocks theming.
 * Imported JSON is validated field-by-field; unknown fields are dropped
 * and nothing from a theme file is ever evaluated or injected as CSS text
 * (colours must be plain hex, numbers are clamped). */
(function (root) {
  const BUILTIN_THEMES = {
    emerald: {
      name: "Emerald", accent: "#006C4B", accentDark: "#5AF0B3",
      accentInk: "#FFFFFF", accentInkDark: "#003825", mint: "#34D399", mintDark: "#34D399",
      radius: 24, density: "comfortable", fontScale: 1, mode: "system",
    },
    ocean: {
      name: "Ocean", accent: "#0369A1", accentDark: "#38BDF8",
      accentInk: "#FFFFFF", accentInkDark: "#082F49", mint: "#0EA5E9", mintDark: "#38BDF8",
      radius: 14, density: "compact", fontScale: 0.95, mode: "dark",
    },
    sunset: {
      name: "Sunset", accent: "#C2410C", accentDark: "#FB923C",
      accentInk: "#FFFFFF", accentInkDark: "#431407", mint: "#F97316", mintDark: "#FB923C",
      radius: 28, density: "spacious", fontScale: 1.05, mode: "light",
    },
  };
  const STORAGE_KEY = "tunnelnest.uiTheme";
  const DENSITIES = ["comfortable", "compact", "spacious"];
  const MODES = ["system", "light", "dark"];
  const clamp = (n, lo, hi) => Math.min(hi, Math.max(lo, n));
  const isHex = (v) => typeof v === "string" && /^#[0-9a-fA-F]{6}$/.test(v.trim());

  function validateTheme(input) {
    if (!input || typeof input !== "object" || Array.isArray(input))
      throw new Error("Theme must be a JSON object.");
    const name = String(input.name || "").trim();
    if (!name || name.length > 40)
      throw new Error("Theme name must be 1–40 characters.");
    if (!isHex(input.accent))
      throw new Error("Theme accent must be a hex colour like #006C4B.");
    const theme = { name, accent: input.accent.trim().toUpperCase() };
    for (const key of ["accentDark", "accentInk", "accentInkDark", "mint", "mintDark"]) {
      if (input[key] === undefined) continue;
      if (!isHex(input[key]))
        throw new Error(`Theme ${key} must be a hex colour like #006C4B.`);
      theme[key] = input[key].trim().toUpperCase();
    }
    const radius = Number(String(input.radius ?? 24).replace(/px$/, ""));
    if (!Number.isFinite(radius))
      throw new Error("Theme radius must be a number of pixels.");
    theme.radius = clamp(Math.round(radius), 0, 40);
    const density = typeof input.density === "number"
      ? (input.density < 0.9 ? "compact" : input.density > 1.1 ? "spacious" : "comfortable")
      : String(input.density || "comfortable").toLowerCase();
    if (!DENSITIES.includes(density))
      throw new Error("Theme density must be comfortable, compact or spacious.");
    theme.density = density;
    const fontScale = Number(input.fontScale ?? 1);
    if (!Number.isFinite(fontScale))
      throw new Error("Theme fontScale must be a number.");
    theme.fontScale = clamp(fontScale, 0.85, 1.25);
    const mode = String(input.mode || "system").toLowerCase();
    if (!MODES.includes(mode))
      throw new Error("Theme mode must be system, light or dark.");
    theme.mode = mode;
    return theme;
  }

  function builtinKeyFor(theme) {
    for (const [key, builtin] of Object.entries(BUILTIN_THEMES))
      if (JSON.stringify(validateTheme(builtin)) === JSON.stringify(theme)) return key;
    return "custom";
  }

  let current = { ...BUILTIN_THEMES.emerald };
  function applyTheme(theme, doc) {
    current = validateTheme(theme);
    const target = doc || (typeof document !== "undefined" ? document : null);
    if (!target?.documentElement) return current;
    const el = target.documentElement;
    const dark = el.dataset?.theme === "dark";
    const set = (prop, value) => el.style?.setProperty?.(prop, value);
    set("--accent", dark && current.accentDark ? current.accentDark : current.accent);
    set("--mint", (dark && (current.mintDark || current.accentDark)) || current.mint || current.accent);
    if (current.accentInk || current.accentInkDark)
      set("--accentInk", dark && current.accentInkDark ? current.accentInkDark : current.accentInk || "#FFFFFF");
    set("--tn-radius", current.radius + "px");
    set("--tn-radius-card", Math.max(0, current.radius - 8) + "px");
    set("--tn-radius-control", Math.min(16, Math.max(4, Math.round(current.radius / 2))) + "px");
    set("--tn-font-scale", String(current.fontScale));
    set("--tn-density", { comfortable: "1", compact: "0.8", spacious: "1.25" }[current.density]);
    if (el.dataset) {
      el.dataset.uiTheme = builtinKeyFor(current);
      el.dataset.density = current.density;
    }
    const select = target.getElementById?.("uiThemeSelect");
    if (select && select.value !== el.dataset?.uiTheme) select.value = el.dataset.uiTheme;
    try { root.TunnelNestDropdowns?.refresh?.(); } catch {}
    return current;
  }
  // applyThemePref() (state.js) calls this after flipping light/dark so
  // the accent variant follows the effective mode.
  function reapply() {
    // Pick up a backend-loaded uiTheme pref (loadPrefs) if it differs.
    try {
      const pref = typeof uiPrefs !== "undefined" ? uiPrefs.uiTheme : null;
      if (pref) {
        const theme = validateTheme(typeof pref === "string" ? JSON.parse(pref) : pref);
        if (JSON.stringify(theme) !== JSON.stringify(current)) return applyTheme(theme);
      }
    } catch { /* keep current theme */ }
    return applyTheme(current);
  }

  async function persistTheme(theme) {
    const text = JSON.stringify(theme);
    try { localStorage.setItem(STORAGE_KEY, text); } catch {}
    try {
      // Existing prefs mechanism (state.js): uiPrefs + localStorage +
      // backend prefs endpoint. Posted directly so a backend that does
      // not know the uiTheme key yet cannot disable other pref writes.
      if (typeof uiPrefs !== "undefined") uiPrefs.uiTheme = text;
      if (typeof api === "function")
        await api("prefs", { key: "uiTheme", value: text });
    } catch { /* backend prefs are best-effort; localStorage already saved */ }
  }
  async function chooseTheme(theme, { persist = true } = {}) {
    const applied = applyTheme(theme);
    // A theme with a fixed mode drives the existing theme preference;
    // "system" leaves the user's light/dark choice alone.
    if (applied.mode !== "system" && typeof setPref === "function") {
      try { await setPref("theme", applied.mode); } catch {}
      applyTheme(applied);
    }
    if (persist) await persistTheme(applied);
    return applied;
  }
  function storedTheme() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      return raw ? validateTheme(JSON.parse(raw)) : null;
    } catch { return null; }
  }
  async function loadTheme() {
    // Backend value arrives through loadPrefs() into uiPrefs.uiTheme
    // (state.js prefs mechanism); localStorage is the offline fallback.
    try {
      const pref = typeof uiPrefs !== "undefined" ? uiPrefs.uiTheme : null;
      if (pref) return applyTheme(typeof pref === "string" ? JSON.parse(pref) : pref);
    } catch { /* fall through to local */ }
    const local = storedTheme();
    if (local) applyTheme(local);
    return current;
  }

  function themeStatus(message) {
    const el = typeof document !== "undefined" && document.getElementById?.("uiThemeStatus");
    if (el) el.textContent = message;
  }
  function wireThemeSettings() {
    if (typeof document === "undefined" || !document.getElementById) return;
    const select = document.getElementById("uiThemeSelect");
    if (select && !select.dataset?.themeWired) {
      if (select.dataset) select.dataset.themeWired = "1";
      select.addEventListener?.("change", async () => {
        const builtin = BUILTIN_THEMES[select.value];
        if (!builtin) { themeStatus("Custom theme — import a theme JSON to change it."); return; }
        await chooseTheme(builtin);
        themeStatus(`${builtin.name} theme applied.`);
      });
    }
    const exportButton = document.getElementById("exportUiTheme");
    if (exportButton && !exportButton.dataset?.themeWired) {
      if (exportButton.dataset) exportButton.dataset.themeWired = "1";
      exportButton.addEventListener?.("click", () => {
        const blob = new Blob([JSON.stringify(current, null, 2) + "\n"],
          { type: "application/json" });
        const name = "tunnelnest-theme-" +
          current.name.toLowerCase().replace(/[^a-z0-9]+/g, "-") + ".json";
        if (typeof downloadShareBlob === "function") downloadShareBlob(blob, name);
        else {
          const url = URL.createObjectURL(blob);
          const a = document.createElement("a");
          a.href = url; a.download = name; a.click();
          setTimeout(() => URL.revokeObjectURL(url), 1000);
        }
        themeStatus(`Exported the ${current.name} theme as JSON.`);
      });
    }
    const importButton = document.getElementById("importUiTheme");
    const importFile = document.getElementById("importUiThemeFile");
    if (importButton && importFile && !importButton.dataset?.themeWired) {
      if (importButton.dataset) importButton.dataset.themeWired = "1";
      importButton.addEventListener?.("click", () => importFile.click?.());
      importFile.addEventListener?.("change", async () => {
        const file = importFile.files?.[0];
        importFile.value = "";
        if (!file) return;
        try {
          if (file.size > 65536) throw new Error("Theme file is too large (64 KiB max).");
          const theme = validateTheme(JSON.parse(await file.text()));
          await chooseTheme(theme);
          themeStatus(`Imported and applied the ${theme.name} theme.`);
        } catch (error) {
          themeStatus("Theme import failed: " + error.message);
        }
      });
    }
  }

  const apiExport = {
    BUILTIN_THEMES, validateTheme, builtinKeyFor, applyTheme, reapply,
    chooseTheme, loadTheme, storedTheme, currentTheme: () => ({ ...current }),
    wireThemeSettings,
  };
  if (typeof module === "object" && module.exports) module.exports = apiExport;
  else {
    root.TunnelNestThemes = apiExport;
    // Apply the stored/Emerald theme immediately (scripts load at the end
    // of <body>), then reconcile with backend prefs without blocking.
    try { applyTheme(storedTheme() || BUILTIN_THEMES.emerald); } catch {}
    wireThemeSettings();
  }
})(typeof globalThis === "object" ? globalThis : this);
