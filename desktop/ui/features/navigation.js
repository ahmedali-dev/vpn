"use strict";

/**
 * Pages, settings, shortcuts and everything that opens the "Add a server" form.
 */
async function quickConnect() {
  if (busy) return;
  if (isRunning()) return stopConnection();
  const profile = savedProfiles.find((p) => p.id === selectedProfileId);
  if (profile) await runProfile(profile);
  else newProfile("ssh");
}
$("quickConnect").onclick = quickConnect;
$("quickTun").onchange = () => {
  quickRoutingOverride = $("quickTun").checked;
  updateDashboard();
};
function showPage(name) {
  $("homePage").hidden = name !== "home";
  $("serversPage").hidden = name !== "servers";
  for (const button of document.querySelectorAll("[data-page]")) {
    if (button.dataset.page === name) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  }
  window.scrollTo?.(0, 0);
}
document.querySelectorAll("[data-page]").forEach((button) => {
  button.onclick = () => showPage(button.dataset.page);
});
document.querySelectorAll("[data-add-server]").forEach((button) => {
  button.onclick = () => newProfile("ssh");
});

/* Single-key shortcuts. They never fire while typing, with modifiers, or
   while a dialog is open. */
function shortcutAction(key, { typing = false, modalOpen = false, modified = false, enabled = true } = {}) {
  if (!enabled || typing || modalOpen || modified) return null;
  if (key === "/") return "search";
  if (key === "c" || key === "C") return "connect";
  if (key === "t" || key === "T") return "theme";
  if (key === "?") return "help";
  return null;
}
/* The letter on the key, also while an Arabic or Cyrillic layout is active. */
function latinKey({ key = "", code = "" }) {
  if (/^[a-z]$/i.test(key)) return key.toLowerCase();
  return /^Key[A-Z]$/.test(code) ? code[3].toLowerCase() : key;
}
/* Ctrl+S: the settings. Ctrl+Shift+S: the servers. Ctrl+L: the connection
   log. Ctrl+B: the sidebar. Also while typing. */
function controlShortcut(event) {
  if (!(event.ctrlKey || event.metaKey) || event.altKey) return null;
  const keys = event.shiftKey ? { s: "servers" } : { s: "settings", l: "log", b: "sidebar" };
  return keys[latinKey(event)] || null;
}
function toggleConnectionLog() {
  return showConnectionLog(!connectionLogShown());
}
document.addEventListener("keydown", (event) => {
  const action = controlShortcut(event);
  if (!action) return;
  event.preventDefault(); // never "save this page"
  if (event.repeat || uiPrefs.shortcutsEnabled === false) return;
  if (action === "settings") {
    if ($("settingsDialog").open) $("closeSettings").click();
    else if (!modalDialogOpen()) $("settingsNav").click();
  }
  if (action === "servers" && ($("serverPopup").open || !modalDialogOpen())) toggleServerPopup();
  if (action === "log" && !modalDialogOpen()) toggleConnectionLog();
  if (action === "sidebar" && !modalDialogOpen()) toggleSidebar();
});
document.addEventListener("keydown", (event) => {
  const target = event.target;
  const typing = !!target?.closest?.("input, textarea, select, [contenteditable]");
  const action = shortcutAction(event.key, {
    typing,
    modalOpen: !!document.querySelector("dialog[open]"),
    modified: event.metaKey || event.ctrlKey || event.altKey,
    enabled: typeof uiPrefs === "undefined" || uiPrefs.shortcutsEnabled !== false,
  });
  if (!action) return;
  event.preventDefault();
  if (action === "search") {
    showPage("servers");
    const search = document.getElementById("searchProfiles");
    search?.focus();
    search?.select?.();
  } else if (action === "theme") {
    document.getElementById("themeToggle")?.click();
  } else if (action === "help") {
    openSettings("shortcuts");
  } else if (typeof quickConnect === "function") {
    quickConnect();
  }
});


/* Settings sections. */
function showSettingsTab(name, focus = false) {
  for (const tab of document.querySelectorAll("[data-settings-tab]")) {
    const active = tab.dataset.settingsTab === name;
    tab.setAttribute("aria-selected", String(active));
    tab.tabIndex = active ? 0 : -1;
    $("settingsPanel-" + tab.dataset.settingsTab).hidden = !active;
    if (active && focus) tab.focus();
  }
}
function openSettings(name) {
  syncPrefControls();
  if (name) showSettingsTab(name);
  const active = [...document.querySelectorAll("[data-settings-tab]")]
    .find((tab) => tab.getAttribute("aria-selected") === "true");
  openDialog($("settingsDialog"), active?.id || "closeSettings");
}
function setupSettingsTabs() {
  const tabs = [...document.querySelectorAll("[data-settings-tab]")];
  tabs.forEach((tab, index) => {
    tab.onclick = () => showSettingsTab(tab.dataset.settingsTab);
    tab.onkeydown = (event) => {
      const forward = getComputedStyle(tab).direction === "rtl" ? "ArrowLeft" : "ArrowRight";
      const step = { ArrowLeft: -1, ArrowRight: 1 }[event.key];
      const next = event.key === "Home" ? 0
        : event.key === "End" ? tabs.length - 1
          : step ? (index + (event.key === forward ? 1 : -1) + tabs.length) % tabs.length : null;
      if (next === null) return;
      event.preventDefault();
      showSettingsTab(tabs[next].dataset.settingsTab, true);
    };
  });
  const notifications = $("openNotificationSettings");
  if (notifications) notifications.onclick = () => {
    closeDialog($("settingsDialog"));
    $("notificationsNav").click();
  };
}
function setupWorkspaceControls() {
  applyThemePref();
  syncPrefControls();
  loadPrefs().then(() => { applyThemePref(); syncPrefControls(); }).catch(() => {});
  $("sidebarToggle").onclick = toggleSidebar;
  $("themeToggle").onclick = () => {
    const order = ["system", "light", "dark"];
    const next = order[(order.indexOf(uiPrefs.theme) + 1) % order.length];
    setPref("theme", next);
  };
  const settingsNav = $("settingsNav");
  if (settingsNav) settingsNav.onclick = () => openSettings();
  setupSettingsTabs();
  const closeSettings = $("closeSettings");
  if (closeSettings) closeSettings.onclick = () => closeDialog($("settingsDialog"));
  const themePref = $("themePref");
  if (themePref) themePref.onchange = () => setPref("theme", themePref.value);
  const closePolicyPref = $("closePolicyPref");
  if (closePolicyPref) closePolicyPref.onchange = () => {
    setPref("closePolicy", closePolicyPref.value);
    const status = $("settingsStatus");
    if (status) status.textContent = closePolicyPref.value === "minimize"
      ? "Closing the window will minimize / hide to tray and keep the connection running."
      : "Closing the window will disconnect and quit (default).";
  };
  const failoverPref = $("failoverEnabledPref");
  if (failoverPref) failoverPref.onchange = () =>
    setPref("failoverEnabled", !!failoverPref.checked);
  const afterLimit = $("afterRetryLimitPref");
  if (afterLimit) afterLimit.onchange = () => setPref("afterRetryLimit", afterLimit.value);
  const autostartPref = $("autostartEnabledPref");
  if (autostartPref) autostartPref.onchange = () =>
    setPref("autostartEnabled", !!autostartPref.checked);
  const shortcutsPref = $("shortcutsEnabledPref");
  if (shortcutsPref) shortcutsPref.onchange = () =>
    setPref("shortcutsEnabled", !!shortcutsPref.checked);
  $("closeConnectionLog").onclick = () => showConnectionLog(false);
  $("reopenConnectionLog").onclick = () => showConnectionLog(true);
  $("connectionLog").addEventListener("keydown", (event) => {
    if (event.key !== "Escape" || !connectionLogExpanded) return;
    event.preventDefault();
    setLogExpanded(false);
  });
  $("reconnectConnection").onclick = async () => { const args = [...lastStartedArgs]; if (!args.length || busy) return; await stopConnection(); await startConnection(args); };
  $("expandLog").onclick = () => setLogExpanded(!connectionLogExpanded);
  $("importInstead").onclick = async () => {
    if (await requestCloseEditor()) openImportDialog();
  };
  for (const [id, mode] of [["manualSsh", "ssh"], ["manualXray", "xray"], ["manualWireguard", "wireguard"]]) {
    const button = $(id);
    if (button)
      button.onclick = () => {
        closeDialog($("importDialog"));
        newProfile(mode);
      };
  }
  $("sharedInput").addEventListener?.("input", syncSharePassword);
  $("closeImport").onclick = () => closeDialog($("importDialog"));
  const chooseFile = () => {
    openImportDialog();
    $("sharedFile").click();
  };
  $("importDropZone").onclick = chooseFile;
  // Files may land anywhere. Text only in the drop zone, so that dragging
  // text into a field stays normal.
  for (const [target, types] of [
    [$("importDropZone"), ["Files", "text/plain", "text/uri-list"]],
    [document.body, ["Files"]],
  ]) {
    const accepts = (event) =>
      Array.from(event.dataTransfer?.types || []).some((type) => types.includes(type));
    let depth = 0;
    target.addEventListener("dragenter", (event) => {
      if (!accepts(event)) return;
      event.preventDefault();
      depth++;
      target.classList.add("isDragging");
    });
    target.addEventListener("dragover", (event) => {
      if (!accepts(event)) return;
      event.preventDefault();
      event.dataTransfer.dropEffect = "copy";
    });
    target.addEventListener("dragleave", () => {
      depth = Math.max(0, depth - 1);
      if (!depth) target.classList.remove("isDragging");
    });
    target.addEventListener("drop", (event) => {
      if (!accepts(event)) return;
      depth = 0;
      target.classList.remove("isDragging");
      handleProfileDrop(event);
    });
  }
  // Dropped files outside an import target must never navigate the desktop window.
  document.addEventListener("dragover", (event) => {
    if (Array.from(event.dataTransfer?.types || []).includes("Files"))
      event.preventDefault();
  });
  document.addEventListener("drop", (event) => {
    if (Array.from(event.dataTransfer?.types || []).includes("Files"))
      event.preventDefault();
  });
}
