"use strict";

/**
 * Shared UI state and control API.
 * Owns the control-session token, current connection/editor state, icon rendering and the native/browser API adapter.
 */
"use strict";
const $ = (id) => document.getElementById(id);
/* What the engine uses when a profile (an imported link) sets no port. */
const DEFAULT_SOCKS_PORT = "1080";
const actionIconPaths = {
  more: '<circle cx="5" cy="12" r="1.3"/><circle cx="12" cy="12" r="1.3"/><circle cx="19" cy="12" r="1.3"/>',
  swap: '<path d="M4 8h14m-4-4 4 4-4 4M20 16H6m4 4-4-4 4-4"/>',
  play: '<path d="m8 5 11 7-11 7Z"/>',
  stop: '<rect x="6" y="6" width="12" height="12" rx="2"/>',
  warning: '<path d="M12 4 2.800 20h18.400Z"/><path d="M12 10v4M12 17h.01"/>',
  edit: '<path d="m16 3 5 5-12 12-6 1 1-6Z"/><path d="m13 6 5 5"/>',
  share:
    '<circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><path d="m8.6 10.5 6.8-4M8.6 13.5l6.8 4"/>',
  trash: '<path d="M3 6h18M9 6V3h6v3M5 6l1 15h12l1-15M10 10v7M14 10v7"/>',
  ssh: '<rect x="3" y="4" width="18" height="16" rx="3"/><path d="m7 9 3 3-3 3M13 15h4"/>',
  network:
    '<circle cx="12" cy="12" r="9"/><ellipse cx="12" cy="12" rx="4" ry="9"/><path d="M3 12h18M5 7h14M5 17h14"/>',
};
function actionIcon(name) {
  return (
    '<svg class="uiIcon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">' +
    actionIconPaths[name] +
    "</svg>"
  );
}

let token = location.hash.slice(1);
const sessionKey = "tunnelnest-control-token";
// Keep the token in the fragment: some embedded browsers do not retain session storage.
// Fragments stay local to the browser and are not sent in HTTP requests.
try {
  if (token) sessionStorage.setItem(sessionKey, token);
  else token = sessionStorage.getItem(sessionKey) || "";
} catch {}
let editorOriginalArgs = [];
let selectedProfileId = 0,
  quickRoutingOverride = null,
  lastStartedArgs = [],
  latestStatus = null;
let helperAvailable = false;
let busy = false,
  lastLogs = "",
  clearOffset = 0,
  administrator = false,
  importedSni = "",
  importGeneration = 0,
  sniOverride = false,
  importTimer,
  currentProfileId = 0,
  savedProfiles = [],
  activeProfileId = 0,
  connectionState = "disconnected",
  profileFilter = "all",
  lastCardState = "",
  vmessDirty = false;
async function api(path, body) {
  if (typeof window !== "undefined" && window.tunnelDesktop?.request)
    return window.tunnelDesktop.request(path, body);
  if (!token)
    throw new Error(
      "Control session is missing. Open the complete CONTROL_URL printed by tunnel -ui.",
    );
  const response = await fetch("/api/" + path, {
    method: body === undefined ? "GET" : "POST",
    headers: { "X-Tunnel-Token": token, "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (response.status === 401) {
    token = "";
    try {
      sessionStorage.removeItem(sessionKey);
    } catch {}
    throw new Error(
      "Control session expired. Open the latest complete CONTROL_URL printed by tunnel -ui.",
    );
  }
  let data;
  try {
    data = await response.json();
  } catch {
    throw new Error(
      response.ok
        ? "Invalid response from the control server."
        : "Control request failed (HTTP " + response.status + ").",
    );
  }
  if (!response.ok)
    throw new Error(
      data?.error || "Control request failed (HTTP " + response.status + ").",
    );
  return data;
}

/* Text variant for endpoints that return plain text (support-bundle
 * file preview). Path may carry a query string. Through the desktop
 * bridge the backend may answer with a string or {text}. */
async function apiText(path) {
  if (typeof window !== "undefined" && window.tunnelDesktop?.request) {
    const data = await window.tunnelDesktop.request(path, undefined);
    if (typeof data === "string") return data;
    if (data && typeof data.text === "string") return data.text;
    throw new Error("Invalid text response from the control server.");
  }
  if (!token)
    throw new Error(
      "Control session is missing. Open the complete CONTROL_URL printed by tunnel -ui.",
    );
  const response = await fetch("/api/" + path, {
    method: "GET",
    headers: { "X-Tunnel-Token": token },
  });
  const text = await response.text();
  if (!response.ok) {
    let message = "";
    try { message = JSON.parse(text)?.error || ""; } catch {}
    throw new Error(message || "Control request failed (HTTP " + response.status + ").");
  }
  return text;
}

/* ---------- Phase 8 UI: preferences, focus, formatting helpers ----------
 * Preferences persist via GET/POST /api/prefs {key,value} when the
 * backend supports it, with localStorage as fallback and a one-way
 * migration of pre-existing local values into the backend. Every
 * helper degrades gracefully when fields/endpoints are absent. */
const PREF_KEYS = ["theme", "sidebar", "connectionLog", "closePolicy", "shortcutsEnabled", "failoverEnabled", "afterRetryLimit", "autostartEnabled", "reconnectMaxAttempts", "reconnectIntervalMs", "reconnectMaxDelayMs"];
const PREF_LOCAL_KEYS = {
  theme: "tunnelnest.theme",
  sidebar: "tunnelnest.sidebar",
  closePolicy: "tunnelnest.closePolicy",
  shortcutsEnabled: "tunnelnest.shortcutsEnabled",
  failoverEnabled: "tunnelnest.failoverEnabled",
  afterRetryLimit: "tunnelnest.afterRetryLimit",
  autostartEnabled: "tunnelnest.autostartEnabled",
  reconnectMaxAttempts: "tunnelnest.reconnectMaxAttempts",
  reconnectIntervalMs: "tunnelnest.reconnectIntervalMs",
  reconnectMaxDelayMs: "tunnelnest.reconnectMaxDelayMs",
  uiTheme: "tunnelnest.uiTheme",
};
/* Reconnect limits, same as the backend. 0 = unlimited / automatic. */
const RECONNECT_LIMITS = {
  reconnectMaxAttempts: [1, 1000],
  reconnectIntervalMs: [500, 600000],
  reconnectMaxDelayMs: [2000, 600000],
};
function normalizePref(key, value) {
  if (value === undefined || value === null || value === "") return undefined;
  if (RECONNECT_LIMITS[key]) {
    const n = Number(value), [min, max] = RECONNECT_LIMITS[key];
    return Number.isInteger(n) && (n === 0 || (n >= min && n <= max)) ? n : undefined;
  }
  if (key === "theme")
    return ["light", "dark", "system"].includes(value) ? value : undefined;
  if (key === "sidebar")
    return ["expanded", "collapsed"].includes(value) ? value : undefined;
  if (key === "connectionLog")
    return ["shown", "hidden"].includes(value) ? value : undefined;
  if (key === "afterRetryLimit")
    return ["release", "block"].includes(value) ? value : undefined;
  if (key === "closePolicy") {
    if (["minimize", "hide", "tray", "background"].includes(value)) return "minimize";
    if (["disconnect", "quit", "exit", "close"].includes(value)) return "disconnect";
    return undefined;
  }
  if (key === "uiTheme") {
    // Stored as a JSON string; full field validation lives in themes.js.
    const text = typeof value === "string" ? value : JSON.stringify(value);
    if (!text || text.length > 4096) return undefined;
    try {
      const parsed = JSON.parse(text);
      return parsed && typeof parsed === "object" && parsed.name && parsed.accent
        ? text : undefined;
    } catch { return undefined; }
  }
  if (key === "shortcutsEnabled" || key === "failoverEnabled" || key === "autostartEnabled") {
    if (typeof value === "boolean") return value;
    if (value === "true" || value === "1" || value === 1) return true;
    if (value === "false" || value === "0" || value === 0) return false;
    return undefined;
  }
  return undefined;
}
function localPref(key) {
  try {
    return normalizePref(key, localStorage.getItem(PREF_LOCAL_KEYS[key]));
  } catch { return undefined; }
}
let uiPrefs = {
  theme: localPref("theme") || "system",
  sidebar: localPref("sidebar") || "expanded",
  connectionLog: localPref("connectionLog") || "shown",
  closePolicy: localPref("closePolicy") || "disconnect",
  shortcutsEnabled: localPref("shortcutsEnabled") !== false,
  failoverEnabled: localPref("failoverEnabled") === true,
  afterRetryLimit: localPref("afterRetryLimit") || "release",
  autostartEnabled: localPref("autostartEnabled") === true,
  reconnectMaxAttempts: localPref("reconnectMaxAttempts") ?? 0,
  reconnectIntervalMs: localPref("reconnectIntervalMs") ?? 0,
  reconnectMaxDelayMs: localPref("reconnectMaxDelayMs") ?? 0,
  uiTheme: localPref("uiTheme"),
};
let prefsBackendAvailable = null;
function effectiveTheme(pref = uiPrefs.theme) {
  if (pref === "light" || pref === "dark") return pref;
  try {
    return typeof matchMedia === "function" &&
      matchMedia("(prefers-color-scheme: dark)").matches
      ? "dark" : "light";
  } catch { return "light"; }
}
function applyThemePref() {
  const effective = effectiveTheme();
  try {
    document.documentElement.dataset.theme = effective;
    document.documentElement.dataset.themePref = uiPrefs.theme;
  } catch {}
  const button = typeof document !== "undefined" && document.getElementById?.("themeToggle");
  if (button) {
    const label = `Theme: ${uiPrefs.theme} (${effective}). Switch theme`;
    button.setAttribute?.("aria-label", label);
    button.title = label;
    button.innerHTML = effective === "dark"
      ? '<svg class="uiIcon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20.5 15.2A8.5 8.5 0 0 1 8.8 3.5 8.5 8.5 0 1 0 20.5 15.2Z"/></svg>'
      : '<svg class="uiIcon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.93 4.93l1.42 1.42m11.3 11.3 1.42 1.42M2 12h2m16 0h2M4.93 19.07l1.42-1.42m11.3-11.3 1.42-1.42"/></svg>';
  }
  const select = typeof document !== "undefined" && document.getElementById?.("themePref");
  if (select && select.value !== uiPrefs.theme) select.value = uiPrefs.theme;
  // UI theme accent variant follows the effective light/dark mode.
  try { globalThis.TunnelNestThemes?.reapply?.(); } catch {}
  return effective;
}
/* Minimized, the sidebar shows only icons, so the names become tooltips. */
function applySidebarPref() {
  const small = uiPrefs.sidebar === "collapsed", button = document.getElementById?.("sidebarToggle");
  if (!button || !document.body?.dataset) return;
  document.body.dataset.sidebar = uiPrefs.sidebar;
  button.setAttribute("aria-expanded", String(!small));
  button.title = (small ? "Open the sidebar" : "Minimize the sidebar") + " (Ctrl+B)";
  button.setAttribute("aria-label", button.title);
  for (const named of document.querySelectorAll(".mainNav button, .serverRail > [data-add-server]"))
    named.title = small ? named.textContent.trim() : "";
}
function toggleSidebar() {
  return setPref("sidebar", uiPrefs.sidebar === "collapsed" ? "expanded" : "collapsed");
}
function syncPrefControls() {
  applySidebarPref();
  const set = (id, value) => {
    const el = document.getElementById?.(id);
    if (el && el.value !== value) el.value = value;
  };
  set("themePref", uiPrefs.theme);
  set("closePolicyPref", uiPrefs.closePolicy);
  set("afterRetryLimitPref", uiPrefs.afterRetryLimit);
  const shortcuts = document.getElementById?.("shortcutsEnabledPref");
  if (shortcuts) shortcuts.checked = uiPrefs.shortcutsEnabled !== false;
  const failover = document.getElementById?.("failoverEnabledPref");
  if (failover) failover.checked = uiPrefs.failoverEnabled === true;
  const autostart = document.getElementById?.("autostartEnabledPref");
  if (autostart) autostart.checked = uiPrefs.autostartEnabled === true;
  if (typeof syncReconnectForm === "function") syncReconnectForm();
  try { globalThis.TunnelNestDropdowns?.refresh(); } catch {}
}
async function setPref(key, value) {
  const normalized = normalizePref(key, value);
  if (normalized === undefined) return uiPrefs[key];
  uiPrefs[key] = normalized;
  try {
    localStorage.setItem(
      PREF_LOCAL_KEYS[key],
      typeof normalized === "boolean" ? String(normalized) : normalized,
    );
  } catch {}
  if (key === "theme") applyThemePref();
  syncPrefControls();
  // The colour theme lives in this window only (themes.js stores it).
  if (key === "uiTheme") return normalized;
  // Every change is sent, whatever happened to earlier ones: one refused or
  // failed save must never stop the following ones.
  try {
    await api("prefs", { key, value: normalized });
    prefsBackendAvailable = true;
  } catch (error) {
    prefsBackendAvailable = false;
    if (typeof showOperationMessage === "function")
      showOperationMessage(`This setting could not be saved and will be lost when the app closes: ${error.message}`, "error");
  }
  return normalized;
}
async function loadPrefs() {
  applyThemePref();
  syncPrefControls();
  let remote;
  try {
    remote = await api("prefs");
    prefsBackendAvailable = true;
  } catch {
    prefsBackendAvailable = false;
    return { ...uiPrefs };
  }
  const source = remote?.prefs && typeof remote.prefs === "object" ? remote.prefs : remote || {};
  for (const key of PREF_KEYS) {
    const remoteValue = normalizePref(key, source[key]);
    if (remoteValue !== undefined) {
      uiPrefs[key] = remoteValue;
      try {
        localStorage.setItem(
          PREF_LOCAL_KEYS[key],
          typeof remoteValue === "boolean" ? String(remoteValue) : remoteValue,
        );
      } catch {}
    } else {
      // One-way migration: a pre-existing local value moves to backend.
      const local = localPref(key);
      if (local !== undefined) {
        uiPrefs[key] = local;
        try { await api("prefs", { key, value: local }); } catch {}
      }
    }
  }
  applyThemePref();
  syncPrefControls();
  return { ...uiPrefs };
}
try {
  if (typeof matchMedia === "function")
    matchMedia("(prefers-color-scheme: dark)").addEventListener?.("change", () => {
      if (uiPrefs.theme === "system") applyThemePref();
    });
} catch {}

/* Focus preservation: describe the focused profile-card action so a
 * re-render can restore focus to the same action on the same profile
 * instead of dropping it to <body>. */
function focusDescriptor(element) {
  if (!element) return null;
  const card = element.closest?.("[data-profile-id]");
  if (card?.dataset?.profileId)
    return {
      profileId: String(card.dataset.profileId),
      action: element.dataset?.action || element.getAttribute?.("data-action") || "pick",
    };
  if (element.id) return { id: element.id };
  return null;
}
function captureProfileFocus() {
  try {
    const active = document.activeElement;
    const cards = document.getElementById?.("profileCards");
    if (!active || !cards?.contains?.(active)) return null;
    return focusDescriptor(active);
  } catch { return null; }
}
function restoreProfileFocus(descriptor) {
  if (!descriptor?.profileId) return false;
  try {
    const selector =
      `[data-profile-id="${descriptor.profileId}"] [data-action="${descriptor.action || "pick"}"]`;
    const target = document.querySelector?.(selector);
    if (target && !target.disabled) { target.focus?.({ preventScroll: true }); return true; }
    const fallback = document.querySelector?.(
      `[data-profile-id="${descriptor.profileId}"] [data-action="pick"]`,
    );
    if (fallback) { fallback.focus?.({ preventScroll: true }); return true; }
  } catch {}
  return false;
}
/* Dialog open/close with explicit autofocus target + focus return. */
const dialogReturnFocus = new WeakMap();
/* Every dialog is modal; the connection log is a part of the page. */
function modalDialogOpen() {
  try {
    return document.querySelectorAll("dialog[open]").length > 0;
  } catch { return false; }
}
function openDialog(dialog, focusTarget) {
  if (!dialog) return;
  try {
    // Only on real dialog elements: test fixtures stub addEventListener
    // by assignment, which would clobber their close() method.
    if (typeof HTMLDialogElement !== "undefined" && dialog instanceof HTMLDialogElement)
    dialog.addEventListener("close", () => {
      // Modal closed: show what changed behind it.
      if (!modalDialogOpen() && typeof updateDashboard === "function")
        updateDashboard();
    }, { once: true });
  } catch {}
  try {
    if (document.activeElement && document.activeElement !== document.body)
      dialogReturnFocus.set(dialog, document.activeElement);
  } catch {}
  if (!dialog.open) dialog.showModal();
  let target = typeof focusTarget === "string" ? $(focusTarget) : focusTarget;
  // Custom dropdowns hide the native select; focus its trigger instead.
  if (target?.id) {
    const trigger = document.getElementById?.(target.id + "-trigger");
    if (trigger) target = trigger;
  }
  try { target?.focus?.({ preventScroll: true }); } catch {}
}
function closeDialog(dialog) {
  if (!dialog) return;
  const back = dialogReturnFocus.get(dialog);
  if (dialog.open) dialog.close();
  dialogReturnFocus.delete(dialog);
  if (!modalDialogOpen() && typeof updateDashboard === "function") {
    try { updateDashboard(); } catch {}
  }
  try {
    if (back?.isConnected !== false && typeof back?.focus === "function")
      back.focus({ preventScroll: true });
  } catch {}
}

/* Asks in a window of the app, not of the system. Resolves to true or false;
 * Escape and a click beside the window mean no. */
function askUser({ title, text, yes, no = "Cancel", danger = false }) {
  const dialog = $("askDialog");
  $("askTitle").textContent = title;
  $("askText").textContent = text;
  $("askYes").textContent = yes;
  $("askNo").textContent = no;
  $("askYes").className = danger ? "danger" : "";
  $("askMark").innerHTML = actionIcon(danger ? "warning" : "swap");
  $("askMark").dataset.tone = danger ? "danger" : "";
  return new Promise((resolve) => {
    const answer = (value) => { closeDialog(dialog); resolve(value); };
    // The close event can come late, when the next question is already open.
    dialog.onclose = () => { if (!dialog.open) resolve(false); };
    dialog.onclick = (event) => { if (event.target === dialog) answer(false); };
    $("askYes").onclick = () => answer(true);
    $("askNo").onclick = () => answer(false);
    openDialog(dialog, danger ? "askNo" : "askYes");
  });
}

/* Show/hide toggles for password fields (SSH + share passwords). */
function setupPasswordToggles() {
  let buttons = [];
  try { buttons = document.querySelectorAll?.("[data-password-for]") || []; } catch {}
  buttons.forEach?.((button) => {
    if (button.dataset.passwordWired) return;
    button.dataset.passwordWired = "1";
    button.addEventListener?.("click", () => {
      const input = $(button.dataset.passwordFor);
      if (!input) return;
      const show = input.type === "password";
      input.type = show ? "text" : "password";
      button.textContent = show ? "Hide" : "Show";
      button.setAttribute?.("aria-pressed", String(show));
      const label = (button.getAttribute?.("aria-label") || "password")
        .replace(/^(Show|Hide)\s+/, "");
      button.setAttribute?.("aria-label", (show ? "Hide " : "Show ") + label);
      input.focus?.({ preventScroll: true });
    });
  });
}

/* Trust warnings an import/save response may flag (insecure TLS, TOFU,
 * allowInsecure...). Accepts several shapes; returns plain strings. */
function trustWarningsFrom(result) {
  const warnings = [];
  const push = (value) => {
    if (typeof value === "string" && value.trim()) warnings.push(value.trim());
    else if (value && typeof value === "object")
      push(value.message || value.warning || value.reason || value.code);
  };
  for (const key of ["trustWarnings", "warnings", "trustWarning", "warning"])
    (Array.isArray(result?.[key]) ? result[key] : [result?.[key]]).forEach(push);
  if (result?.insecure === true || result?.allowInsecure === true)
    warnings.push("This profile accepts unverified TLS certificates (insecure). Only use it if you trust the server operator.");
  if (result?.tofu === true || result?.trustOnFirstUse === true || result?.sshTrustOnFirstUse === true)
    warnings.push("The first server key seen will be trusted and remembered. Use Test connection to see it, and check it with the server operator.");
  return [...new Set(warnings)];
}
function showTrustWarnings(elementId, result) {
  const warnings = trustWarningsFrom(result);
  const el = document.getElementById?.(elementId);
  if (el) {
    el.hidden = !warnings.length;
    el.textContent = warnings.length ? "⚠ Trust warning: " + warnings.join(" ") : "";
  }
  return warnings;
}

/* Real-data formatting for quality/latency (never invents values). */
function formatBytes(bytes) {
  if (bytes === null || bytes === undefined || bytes === "") return null;
  const n = Number(bytes);
  if (!Number.isFinite(n) || n < 0) return null;
  if (n < 1024) return `${Math.round(n)} B`;
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let value = n / 1024, unit = units[0];
  for (let i = 1; i < units.length && value >= 1024; i++) { value /= 1024; unit = units[i]; }
  return `${value >= 100 ? value.toFixed(0) : value.toFixed(1)} ${unit}`;
}
function formatDuration(totalSec) {
  const sec = Math.floor(Number(totalSec));
  if (!Number.isFinite(sec) || sec < 0) return null;
  if (sec < 60) return `${sec}s`;
  if (sec < 3600) return `${Math.floor(sec / 60)}m ${String(sec % 60).padStart(2, "0")}s`;
  return `${Math.floor(sec / 3600)}h ${String(Math.floor((sec % 3600) / 60)).padStart(2, "0")}m`;
}
function formatLatency(ms) {
  if (ms === null || ms === undefined || ms === "") return null;
  const n = Number(ms);
  return Number.isFinite(n) && n >= 0 ? `${Math.round(n)} ms` : null;
}
