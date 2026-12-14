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
    $("confirmProfileDelete").onclick = () => { accepted = true; dialog.close(); };
    $("cancelProfileDelete").onclick = () => dialog.close();
    dialog.showModal();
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
    if (!banner || !text) return;
    text.textContent = message;
    banner.dataset.kind = kind;
    banner.hidden = false;
  } catch {}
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
function renderProfiles() {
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
  const matches = usableProfiles.filter((p) => {
    const d = profileDetails(p);
    return (
      (profileFilter === "all" ||
        (profileFilter === "ssh" ? p.mode === "ssh" : p.mode !== "ssh")) &&
      (p.name + " " + d.server).toLowerCase().includes(query)
    );
  }).sort((a, b) => {
    const ai = recent.indexOf(a.id), bi = recent.indexOf(b.id);
    return (ai < 0 ? Number.MAX_SAFE_INTEGER : ai) - (bi < 0 ? Number.MAX_SAFE_INTEGER : bi);
  });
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
    pick.textContent = p.name;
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
    title.querySelector(".profileMode").innerHTML =
      actionIcon(p.mode === "ssh" ? "ssh" : "network") +
      "<span>" +
      (p.mode === "ssh" ? "SSH / TLS" : "V2RAY") +
      "</span>";
    title.querySelector(".cardStatus").textContent = selected
      ? connectionState.toUpperCase()
      : "READY";
    const meta = document.createElement("div");
    meta.className = "cardMeta";
    for (const [label, value] of [
      ["TRANSPORT", d.network],
      ["TLS SNI", d.sni || "Automatic"],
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
      (selected && isRunning() ? "Disconnect" : "Run profile") +
      "</span>";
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
      currentProfileId = p.id;
      applyArgs(p.args);
      $("profileName").value = p.name;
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
    share.onclick = () => openShare(p);
    for (const [button, label] of [
      [run, selected && isRunning() ? "Disconnect" : "Run profile"],
      [edit, "Edit"],
      [share, "Share"],
      [del, "Delete"],
    ]) {
      button.querySelector("span").remove();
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
    actions.append(run, edit, share, diagnose, del);
    card.append(title, meta, actions);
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
$("removeLegacyProfiles").onclick = () => $("legacyDeleteDialog").showModal();
$("cancelLegacyRemoval").onclick = () => $("legacyDeleteDialog").close();
$("confirmLegacyRemoval").onclick = async () => {
  $("confirmLegacyRemoval").disabled = true;
  try {
    const result = await api("profiles/clear-legacy", {});
    $("legacyDeleteDialog").close();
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
  const values = args();
  const name = $("profileName").value.trim() || profileServerAddress(values) || "New connection";
  $("profileName").value = name;
  if ($("saveProfile").disabled) return;
  $("saveProfile").disabled = true;
  try {
    const p = await api("profiles/save", {
      id: currentProfileId,
      name,
      sessionOnly: false,
      mode: $("mode").value,
      args: args(),
    });
    currentProfileId = p.id;
    selectedProfileId = p.id;
    rememberRecentProfile(p.id);
    await loadProfiles();
    $("error").textContent = "Profile saved locally.";
    showProfiles();
  } catch (e) {
    $("error").textContent = e.message;
  } finally {
    $("saveProfile").disabled = false;
  }
};
