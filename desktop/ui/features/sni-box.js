"use strict";

/**
 * The SNI box. It looks and works the same on the main screen and in the
 * server form: paste button, check while typing, names used before.
 */
const sniBoxes = [];

function createSniBox(box) {
  const input = $(box.dataset.sniFor);
  const check = document.createElement("p");
  check.className = "sniCheck";
  check.id = input.id + "Check";
  check.setAttribute("aria-live", "polite");
  input.setAttribute("aria-describedby", check.id);
  const recent = document.createElement("div");
  recent.className = "sniRecent";
  const paste = document.createElement("button");
  paste.type = "button";
  paste.className = "secondary sniPaste";
  paste.textContent = "Paste";
  input.after(paste);
  box.append(check, recent);

  const put = (text) => {
    input.value = cleanHost(text);
    input.dispatchEvent(new Event("input", { bubbles: true }));
  };
  const render = () => {
    const { tone, text } = describeHost(input.value, box.dataset.automatic);
    check.dataset.tone = tone;
    check.textContent = text;
    input.setAttribute("aria-invalid", String(tone === "bad"));
    const hosts = recentHosts(storedHosts(), savedProfiles, input.value);
    const key = hosts.join(" ");
    if (recent.dataset.key === key) return;
    recent.dataset.key = key;
    recent.hidden = !hosts.length;
    const label = document.createElement("span");
    label.textContent = "Recent";
    recent.replaceChildren(label, ...hosts.map((host) => {
      const chip = document.createElement("button");
      chip.type = "button";
      chip.textContent = host;
      chip.setAttribute("aria-label", "Use " + host);
      chip.onclick = () => { put(host); input.focus(); };
      return chip;
    }));
  };
  input.addEventListener("input", render);
  // A pasted address becomes a plain name as soon as the field is left.
  input.addEventListener("change", () => {
    const clean = cleanHost(input.value);
    if (clean !== input.value) put(clean);
  });
  paste.onclick = async () => {
    try {
      put(await navigator.clipboard.readText());
    } catch {
      check.dataset.tone = "";
      check.textContent = "Press Ctrl+V to paste here.";
    }
    input.focus();
  };
  render();
  return { input, render };
}
/* After the fields were filled by the program, not by typing. */
function refreshSniBoxes() {
  for (const box of sniBoxes) box.render();
}

/* ---------- main screen ---------- */
let sniShown = ""; // "profile id|name" that the field was filled with
let sniSaving = false;
function homeSniProfile() {
  return savedProfiles.find((p) => p.id === (isRunning() && activeProfileId || selectedProfileId));
}
function homeSniChanged(profile) {
  return !!profile && profile.sni !== null && cleanHost($("homeSni").value) !== (profile.sni || "");
}
function renderHomeSni() {
  const profile = homeSniProfile();
  const box = document.getElementById("homeSniBox");
  if (!box) return;
  const none = !!profile && (profile.sni === null || profile.sni === undefined);
  box.hidden = !profile || none;
  $("homeSniNone").hidden = !none;
  if (!profile) return;
  if (none) {
    $("homeSniWhy").textContent = "This server uses neither TLS nor a WebSocket, so it sends no website name.";
    return;
  }
  $("homeSniTitle").textContent = profile.sniIsHost ? "WebSocket host" : "SNI host";
  const note = profile.mode === "wireguard"
    ? "Sent just before WireGuard connects, because WireGuard has no name of its own."
    : profile.sniIsHost ? "This server has no TLS, so this name is used instead of an SNI host." : "";
  $("homeSniNote").textContent = note;
  $("homeSniNote").hidden = !note;
  box.dataset.automatic = profile.mode === "wireguard" ? "no name" : "";
  const shown = profile.id + "|" + profile.sni;
  if (shown !== sniShown) {
    sniShown = shown;
    $("homeSni").value = profile.sni || "";
    refreshSniBoxes();
  }
  $("homeSniFor").textContent = "for " + profile.name;
  const save = $("saveHomeSni");
  save.hidden = !homeSniChanged(profile);
  save.disabled = sniSaving || busy || describeHost($("homeSni").value).tone === "bad";
  save.textContent = isRunning() ? "Save and reconnect" : "Save";
}
async function saveHomeSni() {
  const profile = homeSniProfile();
  if (sniSaving || !homeSniChanged(profile) || $("saveHomeSni").disabled) return;
  const sni = cleanHost($("homeSni").value), again = isRunning();
  sniSaving = true;
  renderHomeSni();
  try {
    await api("profiles/sni", { id: profile.id, sni });
    rememberHost(sni);
    await loadProfiles();
    showOperationMessage(again ? "Host saved. Connecting again…" : "Host saved.", "success");
    if (again) await reconnectWith(savedProfiles.find((p) => p.id === profile.id));
  } catch (error) {
    showOperationMessage("The host was not saved: " + error.message, "error");
  } finally {
    sniSaving = false;
    renderHomeSni();
  }
}
function setupSniBoxes() {
  for (const box of document.querySelectorAll("[data-sni-for]")) sniBoxes.push(createSniBox(box));
  const input = document.getElementById("homeSni");
  if (!input) return;
  input.addEventListener("input", renderHomeSni);
  input.addEventListener("keydown", (event) => {
    if (event.key === "Enter") saveHomeSni();
    if (event.key === "Escape") { sniShown = ""; renderHomeSni(); }
  });
  $("saveHomeSni").onclick = saveHomeSni;
}
