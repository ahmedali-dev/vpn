async function confirmProfileDelete(name, willDisconnect = false) {
  const dialog = $("profileDeleteDialog");
  $("profileDeleteText").textContent = willDisconnect
    ? `“${name}” is connected. TunnelNest will disconnect it, then delete this profile from this device.`
    : `Delete “${name}” from this device?`;
  $("confirmProfileDelete").textContent = willDisconnect
    ? "Disconnect & delete"
    : "Delete from this device";
  return new Promise((resolve) => {
    let accepted = false;
    dialog.onclose = () => resolve(accepted);
    $("confirmProfileDelete").onclick = () => { accepted = true; closeDialog(dialog); };
    $("cancelProfileDelete").onclick = () => closeDialog(dialog);
    // Safe default focus: Cancel, never the destructive button.
    openDialog(dialog, "cancelProfileDelete");
  });
}

"use strict";

/**
 * Operation feedback banner (#operationFeedback in index.html).
 * This helper was called by the delete/legacy-removal flows but never
 * defined, so confirming a delete threw before the request was sent
 * and the profile silently stayed. Keep it defined here, next to its
 * callers, and never let feedback rendering break the operation.
 */
function showOperationMessage(message, kind = "info") {
  try {
    const banner = $("operationFeedback");
    const text = $("operationFeedbackText");
    if (banner && text) {
      text.textContent = message;
      banner.dataset.kind = kind;
      banner.hidden = false;
    }
  } catch {}
  // Floating Console toast as well: the inline banner is invisible when
  // scrolled away or while a dialog is open.
  showToast(message, kind);
}

/* ---------- Console toast system ----------
 * Bottom-centre above the status bar, mono, rounded, kind icon/colour,
 * slide+fade, auto-dismiss (error longer), close button, max 3 stacked
 * (a success/error replaces transient info toasts). Pointer events only
 * on the toast itself so it never blocks dialog buttons beneath it. */
const TOAST_ICONS = { success: "✓", error: "✕", info: "i" };
function toastStack() {
  let stack = document.getElementById?.("toastStack");
  if (!stack && document.createElement && document.body?.appendChild) {
    stack = document.createElement("div");
    stack.id = "toastStack";
    stack.className = "consoleToasts";
    stack.setAttribute?.("aria-live", "polite");
    document.body.appendChild(stack);
  }
  return stack;
}
function dismissToast(toast) {
  if (!toast || toast.dataset?.leaving) return;
  if (toast.dataset) toast.dataset.leaving = "1";
  if (toast._toastTimer) clearTimeout(toast._toastTimer);
  toast.classList?.add?.("toastLeaving");
  const remove = () => { try { toast.remove(); } catch {} };
  const timer = setTimeout(remove, 220);
  timer?.unref?.();
}
function showToast(message, kind = "info") {
  try {
    if (!document.createElement) return null;
    const stack = toastStack();
    if (!stack?.appendChild) return null;
    if (kind !== "info")
      [...(stack.children || [])]
        .filter((t) => t.dataset?.kind === "info")
        .forEach((t) => dismissToast(t));
    let live = [...(stack.children || [])].filter((t) => !t.dataset?.leaving);
    while (live.length >= 3) {
      dismissToast(live[0]);
      live = live.slice(1);
    }
    const toast = document.createElement("div");
    toast.className = "consoleToast toast-" + kind;
    toast.dataset.kind = kind;
    toast.setAttribute?.("role", kind === "error" ? "alert" : "status");
    const icon = document.createElement("span");
    icon.className = "toastIcon";
    icon.setAttribute?.("aria-hidden", "true");
    icon.textContent = TOAST_ICONS[kind] || TOAST_ICONS.info;
    const text = document.createElement("span");
    text.className = "toastText";
    text.textContent = message;
    const close = document.createElement("button");
    close.type = "button";
    close.className = "toastClose";
    close.setAttribute?.("aria-label", "Dismiss notification");
    close.textContent = "×";
    close.onclick = () => dismissToast(toast);
    toast.append(icon, text, close);
    stack.appendChild(toast);
    // Force reflow so the entrance transition runs from the hidden state.
    void toast.offsetWidth;
    toast.classList?.add?.("toastShown");
    const ttl = kind === "error" ? 6000 : 3500;
    toast._toastTimer = setTimeout(() => dismissToast(toast), ttl);
    toast._toastTimer?.unref?.();
    toast.addEventListener?.("mouseenter", () => {
      if (toast._toastTimer) clearTimeout(toast._toastTimer);
    });
    toast.addEventListener?.("mouseleave", () => {
      toast._toastTimer = setTimeout(() => dismissToast(toast), 1600);
      toast._toastTimer?.unref?.();
    });
    return toast;
  } catch { return null; }
}
function hideOperationMessage() {
  try { $("operationFeedback").hidden = true; } catch {}
}

/**
 * Connection library controller.
 * Renders saved profile rows and performs profile selection, loading, saving and run requests.
 */
function profileDetails(p) {
  p.args = p.args || [];
  const get = (flag) => {
    const i = p.args.indexOf(flag);
    return i >= 0 ? p.args[i + 1] || "" : "";
  };
  let server = get("-H"),
    port = get("-P") || "443",
    network = "SSH over TLS",
    sni = get("-S");
  if (p.mode !== "ssh") {
    server = "Imported connection";
    network = "Xray";
    sni = get("-v2ray-sni");
    try {
      const link = get("-v2ray-link");
      if (link.startsWith("vmess://")) {
        const encoded = link.slice(8).replace(/-/g, "+").replace(/_/g, "/");
        const bytes = Uint8Array.from(atob(encoded), (c) => c.charCodeAt(0));
        const data = JSON.parse(new TextDecoder().decode(bytes));
        server = data.add;
        port = data.port;
        network = (data.net || "tcp") + (data.tls === "tls" ? " · TLS" : "");
        sni = p.args.includes("-v2ray-sni") ? sni : data.sni || "";
      } else if (link) {
        const url = new URL(link);
        server = url.hostname;
        port = url.port;
        network = url.searchParams.get("type") || "tcp";
        sni = p.args.includes("-v2ray-sni")
          ? sni
          : url.searchParams.get("sni") || "";
      }
    } catch {}
  }
  return { server, port, network, sni, get };
}
function profileServerAddress(values) {
  const modeIndex = values.indexOf("-mode");
  const mode = modeIndex >= 0 ? values[modeIndex + 1] : "xray";
  const parsed = profileDetails({ mode, args: values });
  return parsed.server === "Imported connection" ? "" : parsed.server;
}
function rememberRecentProfile(id) {
  if (!id) return;
  let ids = [];
  try { ids = JSON.parse(localStorage.getItem("tunnelnest.recentProfiles") || "[]"); } catch {}
  ids = [Number(id), ...ids.filter((value) => Number(value) !== Number(id))].slice(0, 20);
  try {
    localStorage.setItem("tunnelnest.recentProfiles", JSON.stringify(ids));
    localStorage.setItem("tunnelnest.lastProfileId", String(Number(id)));
  } catch {}
  // Durable copy in the profile database: webview localStorage is not
  // reliably retained when the desktop app closes, which is why the
  // last used server was forgotten on relaunch.
  try {
    const pending = api("profiles/remember", { id: Number(id) });
    if (pending && typeof pending.catch === "function") pending.catch(() => {});
  } catch {}
}
function storedLastProfileId() {
  try {
    const last = Number(localStorage.getItem("tunnelnest.lastProfileId") || 0);
    if (last > 0) return last;
    const recent = JSON.parse(localStorage.getItem("tunnelnest.recentProfiles") || "[]");
    return Number(recent[0] || 0);
  } catch { return 0; }
}
function isRunning() {
  return [
    "connected",
    "degraded",
    "connecting",
    "verifying",
    "reconnecting",
    "stopping",
  ].includes(connectionState);
}
function profileFailure(status, state) {
  const stream = status?.transportErrors;
  if (stream?.recentUpstreamFailures > 0 && stream?.lastReason)
    return { category: "transport", reason: stream.lastReason };
  const failure = status?.recovery?.lastFailure;
  if (
    failure?.recoveredAt ||
    (state === "connected" && status?.health?.state !== "degraded")
  )
    return null;
  return failure;
}
let profileSortMode = "recent";
let profileGroupFilter = "";
function localFavoriteIds() {
  try { return JSON.parse(localStorage.getItem("tunnelnest.favoriteProfiles") || "[]").map(Number); }
  catch { return []; }
}
function isFavoriteProfile(p) {
  if (typeof p?.favorite === "boolean") return p.favorite;
  return localFavoriteIds().includes(Number(p?.id));
}
function sortProfiles(list, mode, recent = []) {
  const byName = (a, b) => String(a.name || "").localeCompare(String(b.name || ""));
  const latency = (p) => {
    const n = Number(p?.lastLatencyMs);
    return Number.isFinite(n) && p?.lastLatencyMs !== null && p?.lastLatencyMs !== undefined
      ? n : Number.MAX_SAFE_INTEGER;
  };
  return [...list].sort((a, b) => {
    if (mode === "name") return byName(a, b);
    if (mode === "latency") return latency(a) - latency(b) || byName(a, b);
    if (mode === "favorite")
      return Number(isFavoriteProfile(b)) - Number(isFavoriteProfile(a)) || byName(a, b);
    const ai = recent.indexOf(a.id), bi = recent.indexOf(b.id);
    return (ai < 0 ? Number.MAX_SAFE_INTEGER : ai) -
      (bi < 0 ? Number.MAX_SAFE_INTEGER : bi) || byName(a, b);
  });
}
function renderProfiles() {
  const focusBefore = captureProfileFocus();
  const cards = $("profileCards");
  const usableProfiles = savedProfiles.filter((p) => !p.locked);
  if (!usableProfiles.some((p) => p.id === selectedProfileId)) {
    const last = storedLastProfileId();
    selectedProfileId =
      usableProfiles.find((p) => p.id === last)?.id ||
      usableProfiles[0]?.id ||
      0;
    quickRoutingOverride = null;
  }
  cards.replaceChildren();
  $("profileCount").textContent =
    usableProfiles.length +
    " saved connection" +
    (savedProfiles.length === 1 ? "" : "s");
  const query = $("searchProfiles").value.trim().toLowerCase();
  let recent = [];
  try { recent = JSON.parse(localStorage.getItem("tunnelnest.recentProfiles") || "[]"); } catch {}
  try { syncGroupFilterOptions(usableProfiles); } catch {}
  const matches = sortProfiles(usableProfiles.filter((p) => {
    const d = profileDetails(p);
    const filterOk = profileFilter === "all" ||
      (profileFilter === "favorites" ? isFavoriteProfile(p)
        : profileFilter === "ssh" ? p.mode === "ssh" : p.mode !== "ssh");
    const groupOk = !profileGroupFilter || (p.group || "") === profileGroupFilter;
    const haystack = [p.name, d.server, p.group || "", p.mode === "ssh" ? "ssh" : "v2ray xray"]
      .join(" ").toLowerCase();
    return filterOk && groupOk && haystack.includes(query);
  }), profileSortMode, recent);
  try {
    const count = $("profileMatchCount");
    if (count) count.textContent = query || profileFilter !== "all" || profileGroupFilter
      ? `${matches.length} of ${usableProfiles.length} profiles match`
      : "";
    const clear = $("clearProfileSearch");
    if (clear) clear.hidden = !$("searchProfiles").value;
  } catch {}
  if (!matches.length) {
    const empty = document.createElement("div");
    empty.className = "emptyProfiles";
    const strong = document.createElement("strong");
    strong.textContent = savedProfiles.length
      ? "No matching profiles"
      : "No saved profiles yet";
    const hint = document.createElement("span");
    hint.textContent = savedProfiles.length
      ? "Try another search or filter."
      : "Add an SSH or V2Ray profile to get started.";
    empty.append(strong, hint);
    // v8.2: empty / no-results states always offer the next action.
    const emptyActions = document.createElement("div");
    emptyActions.className = "emptyActions";
    const addEmptyButton = (label, className, handler) => {
      const button = document.createElement("button");
      button.type = "button";
      button.className = className;
      button.textContent = label;
      button.onclick = handler;
      emptyActions.append(button);
    };
    if (savedProfiles.length) {
      addEmptyButton("Clear search & filters", "primary", () => {
        $("searchProfiles").value = "";
        profileFilter = "all";
        profileGroupFilter = "";
        document.querySelectorAll("[data-filter]").forEach((chip) => {
          const active = chip.dataset.filter === "all";
          chip.classList.toggle("selected", active);
          chip.setAttribute("aria-pressed", String(active));
        });
        const group = $("groupFilter");
        if (group) group.value = "";
        renderProfiles();
        $("searchProfiles").focus?.({ preventScroll: true });
      });
    } else {
      addEmptyButton("Add SSH profile", "primary", () => newProfile("ssh"));
      addEmptyButton("Add V2Ray profile", "secondary", () => newProfile("xray"));
      addEmptyButton("Import profile", "secondary", () => openImportDialog());
    }
    empty.append(emptyActions);
    cards.append(empty);
  }
  for (const p of matches) {
    const d = profileDetails(p),
      selected = activeProfileId === p.id && isRunning();
    const card = document.createElement("article");
    card.className =
      "profileCard" +
      (selected ? " running" : "") +
      (p.id === selectedProfileId ? " picked" : "");
    card.dataset.profileId = p.id;
    const title = document.createElement("div");
    title.className = "profileCardTitle";
    title.innerHTML =
      '<div class="cardTop"><span class="profileMode"></span><span class="cardStatus"></span></div><h3></h3><p></p>';
    const pick = document.createElement("button");
    pick.type = "button";
    pick.className = "profilePick";
    pick.dataset.action = "pick";
    pick.textContent = p.name;
    pick.title = p.name;
    pick.setAttribute("aria-pressed", String(p.id === selectedProfileId));
    pick.onclick = () => {
      if (isRunning() || busy) return;
      selectedProfileId = p.id;
      quickRoutingOverride = null;
      rememberRecentProfile(p.id);
      renderProfiles();
    };
    title.querySelector("h3").append(pick);
    title.querySelector("p").textContent = d.server + ":" + d.port;
    title.querySelector("p").title = d.server + ":" + d.port;
    title.querySelector(".profileMode").innerHTML =
      actionIcon(p.mode === "ssh" ? "ssh" : "network") +
      "<span>" +
      (p.mode === "ssh" ? "SSH / TLS" : "V2RAY") +
      "</span>";
    title.querySelector(".cardStatus").textContent = selected
      ? connectionState.toUpperCase()
      : p.id === selectedProfileId
        ? "● SELECTED"
        : "READY";
    title.querySelector(".cardStatus").dataset.state = selected
      ? connectionState
      : p.id === selectedProfileId
        ? "selected"
        : "ready";
    // v8.2: badges are individual chips; latency is colour-coded
    // (good <80ms, ok <180ms, slow otherwise) with the number always shown.
    const badges = [];
    if (isFavoriteProfile(p)) badges.push({ text: "★ Favorite", kind: "favorite" });
    if (p.group) badges.push({ text: "Group: " + p.group, kind: "group" });
    const latencyText = formatLatency(p.lastLatencyMs);
    if (latencyText) {
      const ms = Number(p.lastLatencyMs);
      badges.push({
        text: "Latency " + latencyText,
        kind: ms < 80 ? "latency-good" : ms < 180 ? "latency-ok" : "latency-slow",
      });
    }
    if (Number.isFinite(Number(p.qualityScore)) && p.qualityScore !== null && p.qualityScore !== undefined)
      badges.push({ text: "Quality " + Math.round(Number(p.qualityScore)), kind: "quality" });
    if (p.sessionOnly) badges.push({ text: "Session-only · credentials not saved", kind: "session" });
    const trustFlags = [];
    if ((p.args || []).some((a) => a === "insecure")) trustFlags.push("insecure TLS");
    if ((p.args || []).includes("-ssh-trust-on-first-use")) trustFlags.push("SSH trust-on-first-use");
    if (trustFlags.length) badges.push({ text: "⚠ Trust: " + trustFlags.join(", "), kind: "trust" });
    if (badges.length) {
      const badgeLine = document.createElement("p");
      badgeLine.className = "profileBadges";
      for (const badge of badges) {
        const chip = document.createElement("span");
        chip.className = "badgeChip";
        chip.dataset.kind = badge.kind;
        chip.textContent = badge.text;
        badgeLine.append(chip);
      }
      if (p.lastCheckedAt) badgeLine.title = "Latency checked " + p.lastCheckedAt;
      card.dataset.badges = badges.map((b) => b.text).join(" · ");
      card._badgeLine = badgeLine;
    }
    const meta = document.createElement("div");
    meta.className = "cardMeta";
    for (const [label, value] of [
      ["TRANSPORT", d.network],
      ["TLS SNI", d.sni || "Automatic"],
      ...(formatLatency(p.lastLatencyMs) ? [["LATENCY", formatLatency(p.lastLatencyMs)]] : []),
      ...(p.group ? [["GROUP", p.group]] : []),
    ]) {
      const item = document.createElement("span");
      item.textContent = label;
      const valueNode = document.createElement("strong");
      valueNode.textContent = value;
      item.append(valueNode);
      meta.append(item);
    }
    const actions = document.createElement("div");
    actions.className = "profileCardActions";
    const run = document.createElement("button");
    run.innerHTML =
      actionIcon(selected && isRunning() ? "stop" : "play") +
      "<span>" +
      (selected && isRunning() ? "Disconnect" : "Connect") +
      "</span>";
    run.className = "runProfile" + (selected && isRunning() ? " isRunning" : "");
    run.type = "button";
    run.disabled =
      busy || (isRunning() && !selected) || connectionState === "stopping";
    run.onclick = () => runProfile(p);
    const edit = document.createElement("button");
    edit.className = "secondary";
    edit.type = "button";
    edit.innerHTML = actionIcon("edit") + "<span>Edit</span>";
    edit.onclick = () => {
      if (p.locked) return;
      if ($("connectionView").open && currentProfileId !== p.id && !confirmDiscardEditor()) return;
      currentProfileId = p.id;
      applyArgs(p.args);
      $("profileName").value = p.name;
      if ($("profileGroup")) $("profileGroup").value = p.group || "";
      if ($("profileFavorite")) $("profileFavorite").checked = !!p.favorite;
      if ($("sessionOnly")) $("sessionOnly").checked = !!p.sessionOnly;
      showEditor();
    };
    const del = document.createElement("button");
    del.className = "textbutton danger";
    del.type = "button";
    del.innerHTML = actionIcon("trash") + "<span>Delete</span>";
    del.onclick = async () => {
      const connected = activeProfileId === p.id && isRunning();
      if (!(await confirmProfileDelete(p.name, connected))) return;
      del.disabled = true;
      try {
        showOperationMessage(
          connected
            ? `Disconnecting “${p.name}” before deleting…`
            : `Deleting “${p.name}” from this device…`,
        );
        if (connected) {
          await api("stop", {});
          for (let attempt = 0; attempt < 12 && isRunning(); attempt++) {
            await new Promise((resolve) => setTimeout(resolve, 250));
            await poll();
          }
          if (isRunning())
            throw new Error("The connection is still stopping. The profile was not deleted; wait for disconnect and retry.");
        }
        await api("profiles/delete", { id: p.id });
        if (activeProfileId === p.id) activeProfileId = 0;
        if (currentProfileId === p.id) currentProfileId = 0;
        if (selectedProfileId === p.id) selectedProfileId = 0;
        try {
          const recent = JSON.parse(localStorage.getItem("tunnelnest.recentProfiles") || "[]");
          localStorage.setItem(
            "tunnelnest.recentProfiles",
            JSON.stringify(recent.filter((id) => Number(id) !== Number(p.id))),
          );
          if (Number(localStorage.getItem("tunnelnest.lastProfileId") || 0) === Number(p.id))
            localStorage.removeItem("tunnelnest.lastProfileId");
        } catch {}
        await loadProfiles();
        // Whatever is selected now (next recent/first) becomes the
        // remembered profile, so a relaunch opens on the same server.
        if (selectedProfileId) rememberRecentProfile(selectedProfileId);
        showOperationMessage(`“${p.name}” deleted from this device.`, "success");
        try {
          const next = document.querySelector?.('#profileCards [data-action="delete"]') ||
            $("searchProfiles");
          next?.focus?.({ preventScroll: true });
        } catch {}
      } catch (e) {
        const reason = typeof e === "string" ? e : e?.message || "Unexpected error. Please retry.";
        showOperationMessage(`Could not delete “${p.name}”: ${reason}`, "error");
      } finally {
        del.disabled = false;
      }
    };
    const share = document.createElement("button");
    share.className = "secondary";
    share.type = "button";
    share.innerHTML = actionIcon("share") + "<span>Share</span>";
    share.onclick = () => openShare(p, share);
    run.dataset.action = "run";
    edit.dataset.action = "edit";
    share.dataset.action = "share";
    del.dataset.action = "delete";
    for (const [button, label] of [
      [run, selected && isRunning() ? "Disconnect" : "Run profile"],
      [edit, "Edit"],
      [share, "Share"],
      [del, "Delete"],
    ]) {
      // v8.2: Run keeps its visible label (primary action); the rest
      // stay icon-only with tooltips.
      if (button !== run) button.querySelector("span").remove();
      button.title = label;
      button.setAttribute("aria-label", label + " · " + p.name);
    }
    const diagnose = document.createElement("button");
    diagnose.className = "secondary";
    diagnose.type = "button";
    diagnose.innerHTML = actionIcon("network");
    diagnose.title = "Diagnose profile";
    diagnose.setAttribute("aria-label", "Diagnose profile · " + p.name);
    diagnose.onclick = () => runProfileDiagnostics(p);
    diagnose.hidden = isRunning();
    diagnose.dataset.action = "diagnose";
    const star = document.createElement("button");
    star.className = "secondary favoriteToggle";
    star.type = "button";
    star.dataset.action = "favorite";
    const favorite = isFavoriteProfile(p);
    star.textContent = favorite ? "★" : "☆";
    star.title = favorite ? "Remove favorite" : "Mark favorite";
    star.setAttribute("aria-label", star.title + " · " + p.name);
    star.setAttribute("aria-pressed", String(favorite));
    star.onclick = () => toggleFavorite(p);
    const measure = document.createElement("button");
    measure.className = "secondary measureLatency";
    measure.type = "button";
    measure.dataset.action = "measure";
    measure.textContent = "◷";
    measure.title = "Measure latency";
    measure.setAttribute("aria-label", "Measure latency · " + p.name);
    measure.onclick = () => measureProfileLatency(p, measure);
    actions.append(run, star, measure, edit, share, diagnose, del);
    card.append(title);
    if (card._badgeLine) card.append(card._badgeLine);
    card.append(meta, actions);
    if (activeProfileId === p.id) {
      const failure = profileFailure(latestStatus, connectionState);
      if (failure?.reason) {
        const notice = document.createElement("p");
        notice.className = "connectionFailure";
        notice.setAttribute("role", "status");
        notice.textContent =
          "Last failure · " +
          (failure.category || "connection").toUpperCase() +
          ": " +
          failure.reason;
        card.append(notice);
      }
    }
    cards.append(card);
  }
  if (focusBefore) restoreProfileFocus(focusBefore);
  updateDashboard();
}
async function runProfile(p) {
  if (busy || connectionState === "stopping") return;
  if (isRunning() && activeProfileId !== p.id) return;
  const selected = activeProfileId === p.id;
  if (p.locked) return;
  if (p.needsCredentials) {
    currentProfileId = p.id;
    applyArgs(p.args);
    $("profileName").value = p.name;
    if ($("sessionOnly")) $("sessionOnly").checked = true;
    showEditor();
    $("error").textContent =
      "Enter SSH credentials or paste the protocol link again; credentials were not saved between sessions.";
    return;
  }
  if (selected && isRunning()) {
    await stopConnection();
    return;
  }
  if (selectedProfileId !== p.id) quickRoutingOverride = null;
  activeProfileId = p.id;
  currentProfileId = p.id;
  applyArgs(p.args);
  $("profileName").value = p.name;
  selectedProfileId = p.id;
  rememberRecentProfile(p.id);
  let values = TunnelNestProfileOptions.withSessionTrustDefault(p.args);
  if (quickRoutingOverride !== null) {
    values = TunnelNestProfileOptions.withRouting(values, quickRoutingOverride);
  }
  quickRoutingOverride = null;
  await startConnection(values);
}
async function loadProfiles() {
  try {
    const legacy = await api("profiles/legacy");
    $("legacyNotice").hidden = !legacy.pending;
    $("legacyCount").textContent = legacy.count ? `${legacy.count} old encrypted profile${legacy.count === 1 ? "" : "s"} found.` : "Old vault data found.";
    savedProfiles = (await api("profiles")) || [];
    // Restore the last used/selected server (backend copy first, so it
    // survives closing the app; localStorage only as a fallback).
    if (!savedProfiles.some((p) => p.id === selectedProfileId && !p.locked)) {
      let lastId = 0;
      try { lastId = Number((await api("profiles/last"))?.id || 0); } catch {}
      if (!lastId) lastId = storedLastProfileId();
      if (savedProfiles.some((p) => p.id === lastId && !p.locked))
        selectedProfileId = lastId;
    }
    renderProfiles();
  } catch (e) {
    $("pageError").textContent = "Profiles unavailable: " + e.message;
  }
}
$("removeLegacyProfiles").onclick = () => openDialog($("legacyDeleteDialog"), "cancelLegacyRemoval");
$("cancelLegacyRemoval").onclick = () => closeDialog($("legacyDeleteDialog"));
$("confirmLegacyRemoval").onclick = async () => {
  $("confirmLegacyRemoval").disabled = true;
  try {
    const result = await api("profiles/clear-legacy", {});
    closeDialog($("legacyDeleteDialog"));
    await loadProfiles();
    showOperationMessage(`${result.removed || "Old"} encrypted profile records removed. New profiles are saved locally as plain text.`, "success");
  } catch (error) {
    $("legacyRemovalError").textContent = error.message || String(error);
  } finally { $("confirmLegacyRemoval").disabled = false; }
};
$("dismissOperationFeedback").onclick = hideOperationMessage;
$("profilesNav").onclick = showProfiles;
$("newProfileNav").onclick = () => toggleProfileActions();
$("saveProfile").onclick = async () => {
  if ($("saveProfile").disabled) return;
  if (Object.keys(validateEditor()).length) return;
  const values = args();
  const fragmentName = $("mode").value !== "ssh" ? linkFragmentName($("link").value) : "";
  const name = $("profileName").value.trim() || fragmentName ||
    profileServerAddress(values) || "New connection";
  $("profileName").value = name;
  const sessionOnly = !!$("sessionOnly")?.checked;
  $("saveProfile").disabled = true;
  try {
    const p = await api("profiles/save", {
      id: currentProfileId,
      name,
      sessionOnly,
      favorite: !!$("profileFavorite")?.checked,
      group: $("profileGroup")?.value.trim() || "",
      mode: $("mode").value,
      args: values,
    });
    currentProfileId = p.id;
    selectedProfileId = p.id;
    rememberRecentProfile(p.id);
    editorBaseline = null;
    editorUserEdited = false;
    await loadProfiles();
    const warnings = showTrustWarnings("editorTrustWarning", p);
    $("error").textContent = sessionOnly
      ? "Profile saved. Credentials are session-only and were not written to disk."
      : "Profile saved locally.";
    if (warnings.length)
      showOperationMessage("⚠ Trust warning: " + warnings.join(" "), "error");
    else
      showOperationMessage(`“${name}” saved${sessionOnly ? " (session-only credentials)" : ""}.`, "success");
    closeDialog($("connectionView"));
    showProfiles();
  } catch (e) {
    $("error").textContent = e.message;
  } finally {
    $("saveProfile").disabled = false;
  }
};

/* ---------- favorites, groups, latency measurement ---------- */
function syncGroupFilterOptions(profiles) {
  const select = document.getElementById?.("groupFilter");
  if (!select || !document.createElement) return;
  const groups = [...new Set(profiles.map((p) => p.group).filter(Boolean))].sort();
  const signature = groups.join("\n");
  if (select.dataset?.signature === signature) return;
  if (select.dataset) select.dataset.signature = signature;
  const current = profileGroupFilter;
  select.replaceChildren?.();
  const all = document.createElement("option");
  all.value = ""; all.textContent = "All groups";
  select.append?.(all);
  for (const group of groups) {
    const option = document.createElement("option");
    option.value = group; option.textContent = group;
    select.append?.(option);
  }
  select.value = groups.includes(current) ? current : "";
  profileGroupFilter = select.value;
  try { globalThis.TunnelNestDropdowns?.refresh(); } catch {}
}
async function toggleFavorite(p) {
  const next = !isFavoriteProfile(p);
  const applyLocal = () => {
    const ids = new Set(localFavoriteIds());
    if (next) ids.add(Number(p.id)); else ids.delete(Number(p.id));
    try { localStorage.setItem("tunnelnest.favoriteProfiles", JSON.stringify([...ids])); } catch {}
    p.favorite = next;
  };
  try {
    // Dedicated endpoint updates only the favorite column. Round-tripping
    // the full profile through profiles/save here once persisted
    // session-only credentials (wrong flag) and could destroy the
    // in-session copy; never send args for a favorite toggle.
    const saved = await api("profiles/favorite", { id: p.id, favorite: next });
    if (typeof saved?.favorite === "boolean") p.favorite = saved.favorite;
    else applyLocal();
  } catch (error) {
    showOperationMessage(
      "Favorite was not saved: " + (error?.message || error), "error");
  }
  renderProfiles();
}
function applyLatencyResult(p, result) {
  const source = result?.profile && typeof result.profile === "object" ? result.profile : result || {};
  for (const key of ["lastLatencyMs", "lastCheckedAt", "qualityScore", "favorite", "group"])
    if (source[key] !== undefined) p[key] = source[key];
  if (p.lastLatencyMs === undefined && Number.isFinite(Number(source.latencyMs)))
    p.lastLatencyMs = Number(source.latencyMs);
  return p;
}
async function measureProfileLatency(p, button) {
  if (button) { button.disabled = true; button.textContent = "…"; }
  try {
    const result = await api("profiles/latency", { id: p.id });
    applyLatencyResult(p, result);
    const text = formatLatency(p.lastLatencyMs);
    showOperationMessage(
      text ? `Latency for “${p.name}”: ${text}.` : `Latency measured for “${p.name}”.`,
      "success",
    );
  } catch (e) {
    showOperationMessage(`Could not measure latency for “${p.name}”: ${e.message}`, "error");
  } finally {
    if (button) button.disabled = false;
    renderProfiles();
  }
}
let measuringAll = false;
async function measureAllLatency() {
  if (measuringAll) return;
  measuringAll = true;
  const button = document.getElementById?.("measureAllLatency");
  const targets = savedProfiles.filter((p) => !p.locked).slice(0, 20); // bounded
  if (button) button.disabled = true;
  let done = 0, failed = 0;
  try {
    for (const p of targets) { // sequential: never hammer servers in parallel
      if (button) button.textContent = `Measuring ${done + failed + 1}/${targets.length}…`;
      try {
        applyLatencyResult(p, await api("profiles/latency", { id: p.id }));
        done++;
      } catch { failed++; }
    }
    showOperationMessage(
      targets.length
        ? `Latency measured for ${done} profile${done === 1 ? "" : "s"}${failed ? `, ${failed} failed` : ""}.`
        : "No profiles to measure.",
      failed && !done ? "error" : "success",
    );
  } finally {
    measuringAll = false;
    if (button) { button.disabled = false; button.textContent = "Measure all latency"; }
    renderProfiles();
  }
}
try {
  const sort = document.getElementById?.("profileSort");
  sort?.addEventListener?.("change", () => { profileSortMode = sort.value || "recent"; renderProfiles(); });
  const group = document.getElementById?.("groupFilter");
  group?.addEventListener?.("change", () => { profileGroupFilter = group.value || ""; renderProfiles(); });
  document.getElementById?.("measureAllLatency")?.addEventListener?.("click", measureAllLatency);
  document.getElementById?.("clearProfileSearch")?.addEventListener?.("click", () => {
    $("searchProfiles").value = "";
    renderProfiles();
    $("searchProfiles").focus?.({ preventScroll: true });
  });
} catch {}
