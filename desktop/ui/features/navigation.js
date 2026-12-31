"use strict";

/**
 * Workspace navigation controller.
 * Owns quick-connect actions, add/import menus, drag/drop targets and sidebar navigation.
 */
async function quickConnect() {
  closeProfileActions();
  if (busy) return;
  if (isRunning()) {
    await stopConnection();
    return;
  }
  const profile = savedProfiles.find((p) => p.id === selectedProfileId);
  if (profile) await runProfile(profile);
  else toggleProfileActions(true);
}
$("quickConnect").onclick = quickConnect;
$("quickPower").onclick = quickConnect;
$("quickTun").onchange = () => {
  quickRoutingOverride = $("quickTun").checked;
  updateDashboard();
};
function markRailCurrent(section) {
  document.querySelectorAll("[data-section]").forEach((button) => {
    const current = button.dataset.section === section;
    button.classList.toggle("selected", current);
    if (current) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  });
}
document.querySelectorAll("[data-section]").forEach(
  (button) =>
    (button.onclick = () => {
      if (["overview", "profiles"].includes(button.dataset.section))
        markRailCurrent(button.dataset.section);
      if (button.dataset.section === "logs") $("logsNav").click();
      else if (button.dataset.section === "add") {
        toggleProfileActions(true);
        $("newProfileNav").focus();
      } else {
        showProfiles();
        const target =
          button.dataset.section === "profiles"
            ? $("profilesView")
            : $("overview");
        target.scrollIntoView({ behavior: "smooth" });
      }
    }),
);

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
function closeProfileActions() {
  $("profileActionsMenu").hidden = true;
  $("newProfileNav").setAttribute("aria-expanded", "false");
}
// Every "add" entry point opens the single Add connection dialog.
function toggleProfileActions(force) {
  if (force === false) return closeProfileActions();
  openImportDialog();
}
function setupWorkspaceControls() {
  const actions = $("profileActions"),
    menu = $("profileActionsMenu"),
    trigger = $("newProfileNav");
  // Apply the Stitch dashboard hierarchy to the live application.
  $("connectionTitle").textContent = "Active Tunnel";
  $("networkTitle").textContent = "Connection Quality";
  $("profilesView").querySelector(".toolbar h2").firstChild.textContent = "Profile Library ";
  $("profilesView").querySelector(".toolbar .eyebrow").textContent = "PROFILES · LAST USED FIRST";
  $("profileCount").textContent = "";
  $("dashboard").append($("profilesView"));
  $("connectionSummary").append($("connectionDetails"));
  const metricLabels = document.querySelectorAll(".connectionMetrics dt");
  metricLabels[0].textContent = "Local Proxy";
  metricLabels[1].textContent = "Route Mode";
  metricLabels[2].textContent = "TLS Setting";
  $("activityActions").append($("summaryDisconnect"));
  $("summaryDisconnect").classList.add("logAction");
  $("notificationsNav").className = "secondary orbitIconButton";
  $("overview").querySelector(".intro .eyebrow").textContent = "TUNNELNEST";
  $("overview").querySelector(".intro h1").textContent = "Your route. Fully in view.";
  $("overview").querySelector(".intro .muted").textContent = "Connect to open the full-screen verification log.";
  $("appHeader").append($("checkUpdates"), $("reopenConnectionLog"), $("logsNav"), $("notificationsNav"));
  applyThemePref();
  syncPrefControls();
  loadPrefs().then(() => { applyThemePref(); syncPrefControls(); }).catch(() => {});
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
  const autostartPref = $("autostartEnabledPref");
  if (autostartPref) autostartPref.onchange = () =>
    setPref("autostartEnabled", !!autostartPref.checked);
  const shortcutsPref = $("shortcutsEnabledPref");
  if (shortcutsPref) shortcutsPref.onchange = () =>
    setPref("shortcutsEnabled", !!shortcutsPref.checked);
  $("closeConnectionLog").onclick = () => {
    connectionLogDismissed = true;
    $("connectionLogDialog").close();
    updateDashboard();
    $("reopenConnectionLog").focus?.({ preventScroll: true });
  };
  $("reopenConnectionLog").onclick = () => {
    connectionLogDismissed = false;
    connectionLogCompact = true;
    focusLogOnOpen = true;
    updateDashboard();
  };
  $("connectionLogDialog").addEventListener("keydown", (event) => {
    if (event.key === "Escape" && !$("connectionLogDialog").matches?.(":modal")) {
      if (!connectionLogCompact) { event.preventDefault(); setLogExpanded(false); return; }
      connectionLogDismissed = true;
      $("connectionLogDialog").close();
      updateDashboard();
    }
  });
  $("connectionLogDialog").addEventListener("cancel", () => { connectionLogDismissed = true; updateDashboard(); });
  $("reconnectConnection").onclick = async () => { const args = [...lastStartedArgs]; if (!args.length || busy) return; await stopConnection(); await startConnection(args); };
  $("expandLog").onclick = () => setLogExpanded(connectionLogCompact);
  trigger.addEventListener("keydown", (event) => {
    if (menu.hidden && ["ArrowDown", "ArrowUp"].includes(event.key)) {
      event.preventDefault();
      event.stopPropagation();
      toggleProfileActions(true);
      const choices = Array.from(menu.querySelectorAll("[role=menuitem]"));
      choices[event.key === "ArrowUp" ? choices.length - 1 : 0]?.focus();
    }
  });
  $("newSshProfileAction").onclick = () => newProfile("ssh");
  $("newV2rayProfileAction").onclick = () => newProfile("xray");
  $("importProfileAction").onclick = () => openImportDialog();
  for (const [id, mode] of [["manualSsh", "ssh"], ["manualXray", "xray"]]) {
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
  $("profileDropZone").onclick = chooseFile;
  $("importDropZone").onclick = chooseFile;
  document.addEventListener("click", (event) => {
    if (
      !actions.contains(event.target) &&
      !event.target.closest('[data-section="add"],#quickConnect,#quickPower')
    )
      closeProfileActions();
  });
  document.addEventListener("keydown", (event) => {
    if (menu.hidden) return;
    const choices = Array.from(menu.querySelectorAll("[role=menuitem]")),
      index = choices.indexOf(document.activeElement);
    if (event.key === "Escape") {
      event.preventDefault();
      closeProfileActions();
      trigger.focus();
    } else if (event.key === "Tab") {
      closeProfileActions();
      trigger.focus();
    } else if (["ArrowDown", "ArrowUp", "Home", "End"].includes(event.key)) {
      event.preventDefault();
      const next =
        event.key === "Home"
          ? 0
          : event.key === "End"
            ? choices.length - 1
            : index < 0
              ? event.key === "ArrowUp"
                ? choices.length - 1
                : 0
              : (index +
                  (event.key === "ArrowDown" ? 1 : -1) +
                  choices.length) %
                choices.length;
      choices[next]?.focus();
    }
  });
  const accepts = (event) =>
    Array.from(event.dataTransfer?.types || []).some((type) =>
      ["Files", "text/plain", "text/uri-list"].includes(type),
    );
  for (const target of [actions, $("importDropZone")]) {
    let depth = 0;
    target.addEventListener("dragenter", (event) => {
      if (!accepts(event)) return;
      event.preventDefault();
      depth++;
      target.classList.add("isDragging");
      if (target === actions) toggleProfileActions(true);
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
  const rail = $("appRail"),
    shell = document.querySelector(".appShell"),
    toggle = $("sidebarToggle"),
    menuToggle = $("menuToggle");
  let pinned = uiPrefs.sidebar === "expanded",
    hovered = false,
    keyboardFocus = false,
    drawer = false; // narrow screens: open only on request, never saved
  const narrow = typeof window !== "undefined" && window.matchMedia
    ? window.matchMedia("(max-width: 900px)")
    : null;
  applySidebarPref = () => {
    pinned = uiPrefs.sidebar === "expanded";
    render();
  };
  const render = () => {
    const small = !!narrow?.matches;
    const expanded = small ? drawer : pinned || hovered || keyboardFocus;
    shell.classList.toggle("sidebarExpanded", !small && pinned);
    rail.classList.toggle("railExpanded", expanded);
    toggle.setAttribute("aria-expanded", String(expanded));
    const label = small
      ? "Close menu"
      : pinned
      ? "Collapse sidebar"
      : expanded
        ? "Pin sidebar open"
        : "Expand sidebar";
    toggle.setAttribute("aria-label", label);
    toggle.title = label;
    $("sidebarToggleText").textContent = label;
    const menuLabel = small && drawer ? "Close menu" : "Open menu";
    menuToggle.setAttribute("aria-expanded", String(small && drawer));
    menuToggle.setAttribute("aria-label", menuLabel);
    menuToggle.title = menuLabel;
  };
  const closeDrawer = () => {
    if (!drawer) return;
    // Never leave keyboard focus inside the hidden menu.
    const refocus = rail.contains(document.activeElement);
    drawer = false;
    render();
    if (refocus) menuToggle.focus?.({ preventScroll: true });
  };
  menuToggle.onclick = () => {
    if (drawer) return closeDrawer();
    drawer = true;
    render();
    rail.querySelector?.(".railButton")?.focus?.({ preventScroll: true });
  };
  narrow?.addEventListener?.("change", () => {
    drawer = hovered = keyboardFocus = false;
    render();
  });
  if (narrow) {
    // Close after picking a destination, tapping outside, or Escape.
    rail.addEventListener("click", (event) => {
      if (event.target.closest?.("button") && !event.target.closest("#sidebarToggle")) closeDrawer();
    });
    document.addEventListener("pointerdown", (event) => {
      if (!rail.contains(event.target) && !menuToggle.contains(event.target)) closeDrawer();
    });
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape") closeDrawer();
    });
  }
  toggle.onclick = () => {
    if (narrow?.matches) {
      closeDrawer();
      return;
    }
    pinned = !pinned;
    setPref("sidebar", pinned ? "expanded" : "collapsed");
    render();
  };
  rail.addEventListener("pointerenter", () => {
    hovered = true;
    render();
  });
  rail.addEventListener("pointerleave", () => {
    hovered = false;
    render();
  });
  rail.addEventListener("pointerdown", () => {
    keyboardFocus = false;
  });
  rail.addEventListener("focusin", (event) => {
    if (event.target.matches(":focus-visible")) {
      keyboardFocus = true;
      render();
    }
  });
  rail.addEventListener("focusout", (event) => {
    if (!rail.contains(event.relatedTarget)) {
      keyboardFocus = false;
      render();
    }
  });
  render();
}
