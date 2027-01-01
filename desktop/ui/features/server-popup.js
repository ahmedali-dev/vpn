"use strict";

/**
 * Ctrl+Shift+S: all servers in a small window over the page. Arrow keys move,
 * Enter chooses, E edits and Delete deletes (after a question).
 */
function popupServers() {
  const words = $("serverPopupSearch").value.trim().toLowerCase();
  return serverOrder().filter((p) => `${p.name} ${profileKind(p)} ${p.group || ""}`.toLowerCase().includes(words));
}
function popupButton(profile, action, icon, label) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "secondary iconOnly" + (action === "delete" ? " danger" : "");
  button.dataset.popupAction = action;
  button.innerHTML = actionIcon(icon);
  button.title = `${label} ${profile.name}`;
  button.setAttribute("aria-label", button.title);
  button.onclick = () => popupAction(action, profile.id, button);
  return button;
}
function popupRow(profile) {
  const chosen = profile.id === shownProfile()?.id;
  const row = document.createElement("li"), pick = document.createElement("button");
  row.dataset.popupId = profile.id;
  pick.type = "button";
  pick.className = "railServer popupPick";
  pick.setAttribute("aria-pressed", String(chosen));
  const words = document.createElement("span"), name = document.createElement("strong"), kind = document.createElement("small");
  words.className = "railWords";
  name.textContent = profile.name;
  kind.textContent = [profileKind(profile), servingProfileId() === profile.id ? "in use" : chosen && "chosen"]
    .filter(Boolean).join(" · ");
  words.append(name, kind);
  pick.append(words, serverCheckChip(profile));
  pick.onclick = () => popupAction("choose", profile.id);
  row.append(pick, popupButton(profile, "edit", "edit", "Edit"), popupButton(profile, "delete", "trash", "Delete"));
  return row;
}
function renderServerPopup() {
  const servers = popupServers();
  if (servers.length) return $("serverPopupList").replaceChildren(...servers.map(popupRow));
  const empty = document.createElement("li");
  empty.className = "popupEmpty";
  empty.textContent = savedProfiles.length ? "No server with this name." : "No servers yet.";
  $("serverPopupList").replaceChildren(empty);
}
function popupPicks() {
  return [...$("serverPopupList").querySelectorAll(".popupPick")];
}
function focusPopupRow(index) {
  const picks = popupPicks();
  const pick = picks[Math.max(0, Math.min(index, picks.length - 1))];
  (pick || $("serverPopupAdd")).focus();
  pick?.scrollIntoView?.({ block: "nearest" });
}
async function popupAction(action, id, button = {}) {
  const profile = savedProfiles.find((p) => p.id === id);
  if (!profile) return;
  if (action === "delete") {
    const index = popupServers().findIndex((p) => p.id === id);
    await deleteProfile(profile, button);
    if (!$("serverPopup").open) return;
    renderServerPopup();
    return focusPopupRow(index);
  }
  closeDialog($("serverPopup"));
  if (action === "edit") return editProfile(profile);
  showPage("home");
  await chooseServer(id);
}
function toggleServerPopup() {
  const popup = $("serverPopup");
  if (popup.open) return closeDialog(popup);
  $("serverPopupSearch").value = "";
  renderServerPopup();
  openDialog(popup);
  focusPopupRow(popupPicks().findIndex((pick) => pick.getAttribute("aria-pressed") === "true"));
}
function popupKey(event) {
  if (event.ctrlKey || event.metaKey || event.altKey) return;
  const searching = event.target === $("serverPopupSearch");
  const row = event.target.closest?.("[data-popup-id]"), picks = popupPicks();
  const index = picks.findIndex((pick) => pick.parentElement === row);
  const key = latinKey(event);
  if (key === "ArrowDown") focusPopupRow(index + 1);
  else if (key === "ArrowUp") index > 0 ? focusPopupRow(index - 1) : $("serverPopupSearch").focus();
  else if (searching && key === "Enter") picks[0]?.click();
  else if (!searching && key === "/") $("serverPopupSearch").focus();
  else if (row && key === "e") row.querySelector('[data-popup-action="edit"]').click();
  else if (row && key === "Delete") row.querySelector('[data-popup-action="delete"]').click();
  else return;
  event.preventDefault();
}
$("serverPopup").addEventListener("keydown", popupKey);
$("serverPopup").addEventListener("click", (event) => {
  if (event.target === $("serverPopup")) closeDialog($("serverPopup")); // beside the window
});
$("serverPopupSearch").oninput = renderServerPopup;
$("closeServerPopup").onclick = () => closeDialog($("serverPopup"));
$("serverPopupAdd").onclick = () => { closeDialog($("serverPopup")); newProfile("ssh"); };
