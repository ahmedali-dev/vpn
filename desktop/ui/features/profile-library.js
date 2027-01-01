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
/* A problem that lasts is reported again and again; it is shown once. */
let shownProblem = "";
function showProblem(text) {
  if (text === shownProblem) return;
  shownProblem = text;
  if (text) showToast(text, "error");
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
    // Long messages stay longer, so they can be read to the end.
    const ttl = Math.max(kind === "error" ? 6000 : 3500, String(message).length * 60);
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
  if (p.mode === "wireguard") {
    const endpoint = /^\s*Endpoint\s*=\s*(.+):(\d+)\s*$/im.exec(get("-wg-config"));
    server = endpoint?.[1] || "WireGuard server";
    port = endpoint?.[2] || "";
    network = "WireGuard";
    sni = "";
  } else if (p.mode !== "ssh") {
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
  const query = $("searchProfiles").value.trim().toLowerCase();
  // Search, groups and sorting only help once there is something to search.
  const tools = document.getElementById("libraryTools");
  if (tools?.dataset)
    tools.dataset.compact = String(usableProfiles.length < 6 && !query && profileFilter === "all" && !profileGroupFilter);
  let recent = [];
  try { recent = JSON.parse(localStorage.getItem("tunnelnest.recentProfiles") || "[]"); } catch {}
  try { syncGroupFilterOptions(usableProfiles); } catch {}
  const matches = sortProfiles(usableProfiles.filter((p) => {
    const d = profileDetails(p);
    const filterOk = profileFilter === "all" ||
      (profileFilter === "favorites" ? isFavoriteProfile(p)
        : p.mode === profileFilter);
    const groupOk = !profileGroupFilter || (p.group || "") === profileGroupFilter;
    const haystack = [p.name, d.server, p.group || "", p.mode === "xray" ? "v2ray xray" : p.mode]
      .join(" ").toLowerCase();
    return filterOk && groupOk && haystack.includes(query);
  }), profileSortMode, recent);
  try {
    const count = $("profileMatchCount");
    if (count) count.textContent = query || profileFilter !== "all" || profileGroupFilter
      ? `${matches.length} of ${usableProfiles.length} servers match`
      : "";
    const clear = $("clearProfileSearch");
    if (clear) clear.hidden = !$("searchProfiles").value;
  } catch {}
  if (!matches.length) {
    const empty = document.createElement("div");
    empty.className = "emptyProfiles";
    const strong = document.createElement("strong");
    strong.textContent = savedProfiles.length
      ? "No matching servers"
      : "No servers yet";
    const hint = document.createElement("span");
    hint.textContent = savedProfiles.length
      ? "Try another search or filter."
      : "Add an SSH, Xray or WireGuard server to get started.";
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
      addEmptyButton("Add a server", "primary", () => newProfile("ssh"));
      addEmptyButton("Import", "secondary", () => openImportDialog());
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
    pick.onclick = () => chooseServer(p.id);
    title.querySelector("h3").append(pick);
    title.querySelector("p").textContent = [d.server, d.port].filter(Boolean).join(":");
    title.querySelector("p").title = title.querySelector("p").textContent;
    const mode = title.querySelector(".profileMode"), kind = document.createElement("span");
    mode.innerHTML = actionIcon(p.mode === "ssh" ? "ssh" : "network");
    kind.textContent = profileKind(p);
    mode.append(kind);
    title.querySelector(".cardStatus").textContent = selected
      ? "● " + connectionState[0].toUpperCase() + connectionState.slice(1)
      : "";
    title.querySelector(".cardStatus").dataset.state = selected
      ? connectionState
      : p.id === selectedProfileId
        ? "selected"
        : "ready";
    title.querySelector(".cardTop").append?.(serverCheckChip(p));
    // v8.2: badges are individual chips; latency is colour-coded
    // (good <80ms, ok <180ms, slow otherwise) with the number always shown.
    const badges = [];
    if (p.group) badges.push({ text: "Group: " + p.group, kind: "group" });
    if (p.sessionOnly) badges.push({ text: "Session-only · credentials not saved", kind: "session" });
    const trustFlags = [];
    if ((p.args || []).some((a) => a === "insecure")) trustFlags.push("certificate not verified");
    if ((p.args || []).includes("-ssh-trust-on-first-use")) trustFlags.push("server key not confirmed");
    if (trustFlags.length) badges.push({ text: "⚠ " + trustFlags.join(", "), kind: "trust" });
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
      card.dataset.badges = badges.map((b) => b.text).join(" · ");
      card._badgeLine = badgeLine;
    }
    const actions = document.createElement("div");
    actions.className = "profileCardActions";
    const run = document.createElement("button");
    const canSwitch = isRunning() && !selected;
    run.innerHTML =
      actionIcon(selected ? "stop" : canSwitch ? "swap" : "play") +
      "<span>" +
      (selected ? "Disconnect" : canSwitch ? "Switch" : "Connect") +
      "</span>";
    run.className = "runProfile" + (selected && isRunning() ? " isRunning" : "");
    run.type = "button";
    run.disabled = busy || connectionState === "stopping";
    run.onclick = () => (canSwitch ? switchProfile(p) : runProfile(p));
    const edit = document.createElement("button");
    edit.className = "secondary";
    edit.type = "button";
    edit.innerHTML = actionIcon("edit") + "<span>Edit</span>";
    edit.onclick = () => editProfile(p);
    const del = document.createElement("button");
    del.className = "textbutton danger";
    del.type = "button";
    del.innerHTML = actionIcon("trash") + "<span>Delete</span>";
    del.onclick = () => deleteProfile(p, del);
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
      [run, selected ? "Disconnect" : canSwitch ? "Switch to this server" : "Connect"],
      [edit, "Edit"],
      [share, "Share"],
      [del, "Delete"],
    ]) {
      button.title = label;
      button.setAttribute("aria-label", label + " · " + p.name);
    }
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
    // Rare and destructive actions live in a menu, away from Connect.
    for (const button of [edit, share, del]) {
      button.className = button === del ? "menuItem danger" : "menuItem";
      button.setAttribute("role", "menuitem");
    }
    actions.append(run, star, ...profileMenu(p, [edit, share, del]));
    card.append(title);
    if (card._badgeLine) card.append(card._badgeLine);
    card.append(actions);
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
function profileKind(p) {
  if (p.mode === "ssh") return "SSH";
  if (p.mode === "wireguard") return "WireGuard";
  const args = p.args || [], at = args.indexOf("-v2ray-link");
  const scheme = String(at < 0 ? "" : args[at + 1]).split(":")[0].toLowerCase();
  return { vless: "VLESS", vmess: "VMess", trojan: "Trojan", ss: "Shadowsocks", hysteria2: "Hysteria2", hy2: "Hysteria2", tuic: "TUIC" }[scheme] || "V2Ray";
}
let openProfileMenu = 0; // survives list re-renders
function profileMenu(p, items) {
  const more = document.createElement("button");
  more.type = "button";
  more.className = "secondary moreActions";
  more.dataset.action = "more";
  more.innerHTML = actionIcon("more");
  more.title = "More actions";
  more.setAttribute("aria-label", "More actions · " + p.name);
  more.setAttribute("aria-haspopup", "menu");
  const menu = document.createElement("div");
  menu.className = "profileMenu";
  menu.setAttribute("role", "menu");
  menu.append(...items);
  const show = (open) => {
    menu.hidden = !open;
    more.setAttribute("aria-expanded", String(open));
    openProfileMenu = open ? p.id : openProfileMenu === p.id ? 0 : openProfileMenu;
  };
  show(openProfileMenu === p.id);
  more.onclick = () => {
    const open = menu.hidden;
    document.querySelectorAll(".profileMenu").forEach((other) => { other.hidden = true; });
    show(open);
    if (open) items[0].focus?.();
  };
  menu.addEventListener?.("click", () => show(false));
  menu.addEventListener?.("keydown", (event) => {
    const step = { ArrowDown: 1, ArrowUp: -1 }[event.key];
    if (step) {
      event.preventDefault();
      items[(items.indexOf(document.activeElement) + step + items.length) % items.length].focus();
    } else if (["Escape", "Tab"].includes(event.key)) {
      if (event.key === "Escape") event.stopPropagation();
      show(false);
      more.focus();
    }
  });
  return [more, menu];
}
document.addEventListener?.("click", (event) => {
  if (!openProfileMenu || event.target?.closest?.(".profileMenu, .moreActions")) return;
  openProfileMenu = 0;
  document.querySelectorAll(".profileMenu").forEach((menu) => { menu.hidden = true; });
  document.querySelectorAll(".moreActions").forEach((more) => more.setAttribute("aria-expanded", "false"));
});
/* Opens a saved profile in the editor, optionally at one field. */
/* Asks first. A running server is disconnected before it is deleted. */
async function deleteProfile(p, button) {
  const connected = activeProfileId === p.id && isRunning();
  if (!(await confirmProfileDelete(p.name, connected))) return;
  button.disabled = true;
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
    button.disabled = false;
  }
}
async function editProfile(p, field) {
  if (p.locked) return;
  if (currentProfileId !== p.id && editorHasChanges() && !(await confirmDiscardEditor())) return;
  currentProfileId = p.id;
  applyArgs(p.args);
  $("profileName").value = p.name;
  if ($("profileGroup")) $("profileGroup").value = p.group || "";
  if ($("profileFavorite")) $("profileFavorite").checked = !!p.favorite;
  if ($("sessionOnly")) $("sessionOnly").checked = !!p.sessionOnly;
  showEditor();
  if (field && typeof revealEditorField === "function") revealEditorField(field);
}
/* One click from one server to another. */
async function switchProfile(p) {
  if (busy || connectionState === "stopping") return;
  if (!isRunning() || activeProfileId === p.id) return runProfile(p);
  showOperationMessage(
    lastStartedArgs.includes("-tun")
      ? `Switching to “${p.name}”. Traffic uses your normal connection for a moment.`
      : `Switching to “${p.name}”…`,
  );
  await reconnectWith(p);
}
/* Connects again, with full-device VPN as it is now: protection must never
   end only because the server or its SNI host changed. */
async function reconnectWith(p) {
  const tun = latestStatus?.tunActive === true || lastStartedArgs.includes("-tun");
  await stopConnection();
  if (isRunning()) return;
  if (tun) {
    selectedProfileId = p.id; // choosing another server resets the override
    quickRoutingOverride = true;
  }
  await runProfile(p);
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
      "Enter the login or paste the link again; it was not saved between sessions.";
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
    await loadServerChecks();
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
    showProblem("The saved servers could not be read: " + e.message);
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
$("saveProfile").onclick = async () => {
  if ($("saveProfile").disabled) return;
  if (Object.keys(validateEditor()).length) return;
  const values = args();
  const fragmentName = $("mode").value === "xray" ? linkFragmentName($("link").value) : "";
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
    if (!isRunning()) selectedProfileId = p.id;
    rememberRecentProfile(p.id);
    rememberHost(p.sni);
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
try {
  const sort = document.getElementById?.("profileSort");
  sort?.addEventListener?.("change", () => { profileSortMode = sort.value || "recent"; renderProfiles(); });
  const group = document.getElementById?.("groupFilter");
  group?.addEventListener?.("change", () => { profileGroupFilter = group.value || ""; renderProfiles(); });
  document.getElementById?.("clearProfileSearch")?.addEventListener?.("click", () => {
    $("searchProfiles").value = "";
    renderProfiles();
    $("searchProfiles").focus?.({ preventScroll: true });
  });
} catch {}
