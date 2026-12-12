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
document.querySelectorAll("[data-section]").forEach(
  (button) =>
    (button.onclick = () => {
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

function closeProfileActions() {
  $("profileActionsMenu").hidden = true;
  $("newProfileNav").setAttribute("aria-expanded", "false");
}
function toggleProfileActions(force) {
  const open = force ?? $("profileActionsMenu").hidden;
  $("profileActionsMenu").hidden = !open;
  $("newProfileNav").setAttribute("aria-expanded", String(open));
}
function setupWorkspaceControls() {
  const actions = $("profileActions"),
    menu = $("profileActionsMenu"),
    trigger = $("newProfileNav");
  // Apply the selected Orbit dashboard hierarchy to the live application.
  $("connectionTitle").textContent = "Selected connection";
  $("networkTitle").textContent = "Connection activity";
  $("profilesView").querySelector(".toolbar h2").firstChild.textContent = "Recent connections ";
  $("profilesView").querySelector(".toolbar .eyebrow").textContent = "LOCAL · LAST USED FIRST";
  $("profileCount").textContent = "Your recent routes are saved on this device.";
  $("dashboard").append($("profilesView"));
  $("connectionSummary").append(document.querySelector(".connectionMetrics"));
  const metricLabels = document.querySelectorAll(".connectionMetrics dt");
  metricLabels[1].textContent = "ROUTE MODE";
  metricLabels[2].textContent = "TLS SETTING";
  $("activityActions").append($("summaryDisconnect"));
  $("summaryDisconnect").classList.add("logAction");
  $("notificationsNav").className = "secondary orbitIconButton";
  $("overview").querySelector(".intro h1").textContent = "Your route. Fully in view.";
  $("overview").querySelector(".intro .muted").textContent = "Connect to open the full-screen verification log.";
  $("appHeader").append($("checkUpdates"), $("reopenConnectionLog"), $("logsNav"), $("notificationsNav"));
  const setTheme = (dark) => { document.documentElement.dataset.theme = dark ? "dark" : "light"; const button = $("themeToggle"); button.setAttribute("aria-label", dark ? "Switch to light theme" : "Switch to dark theme"); button.title = button.getAttribute("aria-label"); button.innerHTML = dark ? '<svg class="uiIcon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20.5 15.2A8.5 8.5 0 0 1 8.8 3.5 8.5 8.5 0 1 0 20.5 15.2Z"/></svg>' : '<svg class="uiIcon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.93 4.93l1.42 1.42m11.3 11.3 1.42 1.42M2 12h2m16 0h2M4.93 19.07l1.42-1.42m11.3-11.3 1.42-1.42"/></svg>'; try { localStorage.setItem("tunnelnest.theme", dark ? "dark" : "light"); } catch {} };
  try { setTheme(localStorage.getItem("tunnelnest.theme") === "dark"); } catch { setTheme(false); }
  $("themeToggle").onclick = () => setTheme(document.documentElement.dataset.theme !== "dark");
  $("closeConnectionLog").onclick = () => { connectionLogDismissed = true; $("connectionLogDialog").close(); updateDashboard(); };
  $("reopenConnectionLog").onclick = () => { connectionLogDismissed = false; connectionLogCompact = false; updateDashboard(); };
  $("connectionLogDialog").addEventListener("cancel", () => { connectionLogDismissed = true; updateDashboard(); });
  $("reconnectConnection").onclick = async () => { const args = [...lastStartedArgs]; if (!args.length || busy) return; await stopConnection(); await startConnection(args); };
  $("overview").querySelector("footer > span").textContent = "LOCAL PROFILE LIBRARY";
  $("expandLog").onclick = () => { connectionLogCompact = !connectionLogCompact; $("expandLog").textContent = connectionLogCompact ? "Expand" : "Minimize"; $("expandLog").setAttribute("aria-expanded", String(!connectionLogCompact)); updateDashboard(); };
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
  $("importProfileAction").onclick = () => {
    openImportDialog();
    $("sharedInput").focus();
  };
  $("closeImport").onclick = () => $("importDialog").close();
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
    toggle = $("sidebarToggle");
  let pinned = false,
    hovered = false,
    keyboardFocus = false;
  try {
    pinned = localStorage.getItem("tunnelnest-sidebar") === "expanded";
  } catch {}
  const render = () => {
    const expanded = pinned || hovered || keyboardFocus;
    shell.classList.toggle("sidebarExpanded", pinned);
    rail.classList.toggle("railExpanded", expanded);
    toggle.setAttribute("aria-expanded", String(expanded));
    const label = pinned
      ? "Collapse sidebar"
      : expanded
        ? "Pin sidebar open"
        : "Expand sidebar";
    toggle.setAttribute("aria-label", label);
    toggle.title = label;
    $("sidebarToggleText").textContent = label;
  };
  toggle.onclick = () => {
    pinned = !pinned;
    try {
      localStorage.setItem(
        "tunnelnest-sidebar",
        pinned ? "expanded" : "collapsed",
      );
    } catch {}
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
