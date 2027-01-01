"use strict";

/**
 * The servers beside the main screen, and the same choice as a menu when the
 * window is narrow.
 */
/* The saved server that carries the connection now; a backup may have taken over. */
function servingProfileId() {
  return isRunning() ? latestStatus?.connection?.profileId || activeProfileId : 0;
}
function serverOrder() {
  return sortProfiles(savedProfiles.filter((p) => !p.locked), "favorite");
}
function editButton(profile) {
  const edit = document.createElement("button");
  edit.type = "button";
  edit.className = "secondary iconOnly railEdit";
  edit.innerHTML = actionIcon("edit");
  edit.title = "Edit " + profile.name;
  edit.setAttribute("aria-label", "Edit " + profile.name);
  edit.onclick = () => editProfile(profile);
  return edit;
}
function railRow(profile) {
  const chosen = profile.id === shownProfile()?.id;
  const row = document.createElement("button");
  row.type = "button";
  row.className = "railServer";
  row.dataset.railId = profile.id;
  row.title = profile.name;
  // Shown in the minimized sidebar.
  row.dataset.short = profile.name.split(/\s+/).slice(0, 2).map((word) => Array.from(word)[0] || "").join("").toUpperCase();
  row.setAttribute("aria-pressed", String(chosen));
  const words = document.createElement("span");
  words.className = "railWords";
  const name = document.createElement("strong");
  name.textContent = profile.name;
  const kind = document.createElement("small");
  kind.textContent = servingProfileId() === profile.id ? profileKind(profile) + " · in use" : profileKind(profile);
  words.append(name, kind);
  const chip = serverCheckChip(profile);
  chip.textContent = chip.textContent.split(" · ")[0]; // the speed is under Servers
  row.append(words, chip);
  row.onclick = () => chooseServer(profile.id);
  const line = document.createElement("div");
  line.className = "railLine";
  line.append(row, editButton(profile));
  return line;
}
let pickerKey = "";
function renderServerPicker() {
  const rail = document.getElementById("railServers"), select = document.getElementById("homeServer");
  if (!rail || !select) return;
  const servers = serverOrder(), chosen = shownProfile()?.id || 0;
  const key = JSON.stringify([chosen, servingProfileId(), checkingServer,
    servers.map((p) => [p.id, p.name, p.mode, p.updatedAt, serverChecks.get(p.id)?.checkedAt, serverChecks.get(p.id)?.error])]);
  if (key === pickerKey) return;
  pickerKey = key;
  const focused = document.activeElement?.dataset?.railId;
  rail.replaceChildren(...servers.map(railRow));
  if (focused) rail.querySelector(`[data-rail-id="${focused}"]`)?.focus({ preventScroll: true });
  select.replaceChildren(...servers.map((profile) => {
    const check = describeCheck(serverChecks.get(profile.id));
    const option = document.createElement("option");
    option.value = profile.id;
    option.textContent = [profile.name, profileKind(profile), check.state === "none" ? "" : check.text]
      .filter(Boolean).join(" · ");
    return option;
  }));
  select.value = chosen;
  const picker = document.getElementById("serverPicker");
  if (picker) picker.hidden = !servers.length;
  refreshDropdowns();
}
/* Choosing another server while connected changes to it. */
async function chooseServer(id) {
  const profile = savedProfiles.find((p) => p.id === id);
  if (!profile || id === shownProfile()?.id) return;
  if (busy || connectionState === "stopping") { pickerKey = ""; renderServerPicker(); return; }
  if (isRunning()) {
    const change = await askUser({
      title: `Change to “${profile.name}”?`,
      text: "TunnelNest connects to this server instead. Open downloads are interrupted.",
      yes: "Change server", no: "Stay connected",
    });
    if (change) await switchProfile(profile);
    pickerKey = "";
    renderServerPicker();
    return;
  }
  selectedProfileId = id;
  quickRoutingOverride = null;
  rememberRecentProfile(id);
  renderProfiles();
}
if (document.getElementById("homeServer"))
  $("homeServer").onchange = () => chooseServer(Number($("homeServer").value));
if (document.getElementById("editHomeServer"))
  $("editHomeServer").onclick = () => {
    const profile = shownProfile();
    if (profile) editProfile(profile);
  };
