"use strict";

/**
 * Profile editor controller.
 * Reads imported transport details, resets editor state and applies stored arguments to form controls.
 */
const MODE_NAMES = { ssh: "SSH", xray: "Xray", wireguard: "WireGuard" };
function editorTitle() {
  return currentProfileId ? "Edit server" : "Add a server";
}
function setMode() {
  const mode = $("mode").value;
  for (const [id, shown] of [["ssh", "ssh"], ["ray", "xray"], ["wireguard", "wireguard"]])
    $(id).hidden = mode !== shown;
  for (const tab of document.querySelectorAll("[data-editor-mode]")) {
    const selected = tab.dataset.editorMode === mode;
    tab.classList.toggle("selected", selected);
    tab.setAttribute("aria-selected", String(selected));
    tab.tabIndex = selected ? 0 : -1;
  }
  $("editorModeBadge").textContent = MODE_NAMES[mode] || mode;
  $("editorTitle").textContent = editorTitle();
  refreshTrust();
}
$("mode").onchange = setMode;
for (const tab of document.querySelectorAll("[data-editor-mode]")) {
  tab.addEventListener("click", () => {
    $("mode").value = tab.dataset.editorMode;
    $("mode").dispatchEvent(new Event("change"));
  });
  tab.addEventListener("keydown", (event) => {
    if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key)) return;
    event.preventDefault();
    const tabs = [...document.querySelectorAll("[data-editor-mode]")];
    const index = tabs.indexOf(tab);
    const next = event.key === "Home" ? tabs[0]
      : event.key === "End" ? tabs[tabs.length - 1]
      : tabs[(index + (event.key === "ArrowRight" ? 1 : -1) + tabs.length) % tabs.length];
    if (!next) return;
    $("mode").value = next.dataset.editorMode;
    $("mode").dispatchEvent(new Event("change"));
    next.focus();
  });
}
$("pinMode").onchange = () => {
  $("manualPin").hidden = $("pinMode").value !== "manual";
  $("insecureNotice").hidden = $("pinMode").value !== "insecure";
};
$("sshPinMode").onchange = () => {
  $("sshManualPin").hidden = $("sshPinMode").value !== "manual";
  $("sshInsecureNotice").hidden = $("sshPinMode").value !== "insecure";
};
function refreshTransportFields(network, security) {
  const web = ["ws", "httpupgrade", "xhttp"].includes(network);
  const tls = security !== "none";
  $("wsDetails").hidden = !web;
  // Without TLS there is no SNI; the WebSocket host does its job.
  $("sniLinkBox").hidden = !tls;
  $("wsHostBox").hidden = !web;
  $("wsHostBox").dataset.sections = tls ? "advanced" : "basic";
  $("wsHostNote").hidden = tls;
  $("transportExtras").hidden =
    !["grpc", "xhttp"].includes(network) && security !== "reality";
  $("grpcOptions").hidden = network !== "grpc";
  $("xhttpModeOptions").hidden = network !== "xhttp";
  $("xhttpExtraOptions").hidden = network !== "xhttp";
  $("realityOptions").hidden = security !== "reality";
}
async function readProfile() {
  const link = $("link").value.trim(),
    generation = ++importGeneration;
  if (!link) return;
  try {
    const p = await api("import", { link });
    if (generation !== importGeneration || $("link").value.trim() !== link)
      return;
    const imported = p.SNI || "";
    $("profile").textContent =
      p.Protocol.toUpperCase() +
      " · " +
      p.Address +
      ":" +
      p.Port +
      " · " +
      p.Network +
      (p.Security === "none"
        ? " · No TLS"
        : imported
        ? " · SNI " + imported
        : " · No SNI in link · Automatic TLS name: " +
          (p.EffectiveSNI || p.Address) +
          " (" +
          p.SNISource +
          ")");
    showTrustWarnings("editorTrustWarning", p);
    const fragmentName = linkFragmentName(link);
    if (fragmentName && !$("profileName").value.trim()) {
      $("profileName").value = fragmentName;
      $("profile").textContent += " · Name from link: " + fragmentName;
    }
    if (!sniOverride) $("sni").value = imported;
    importedSni = imported;
    $("sni").placeholder = imported
      ? "Use the SNI in the link"
      : "Automatic: " + (p.EffectiveSNI || p.Address);
    $("vmessFields").hidden = p.Protocol !== "vmess";
    vmessDirty = false;
    if (p.Protocol === "vmess") {
      for (const [id, key] of [
        ["vmessAddress", "Address"],
        ["vmessPort", "Port"],
        ["vmessUUID", "UUID"],
        ["vmessNetwork", "Network"],
        ["vmessTLS", "Security"],
        ["vmessCipher", "Cipher"],
        ["vmessFingerprint", "Fingerprint"],
      ])
        $(id).value =
          p[key] || { vmessCipher: "auto", vmessFingerprint: "" }[id] || "";
      $("vmessALPN").value = (p.ALPN || []).join(",");
    }
    refreshDropdowns();
    $("wsHost").value = p.Host || "";
    $("wsPath").value = p.Path || "/";
    $("grpcService").value = p.ServiceName || "";
    $("xhttpMode").value = p.XHTTPMode || "auto";
    $("xhttpExtra").value = p.XHTTPExtra ? JSON.stringify(p.XHTTPExtra) : "";
    $("realitySpiderX").value = p.RealitySpiderX || "/";
    if ($("realityPublicKey"))
      $("realityPublicKey").value = p.RealityPublicKey || "";
    if ($("realityShortId")) $("realityShortId").value = p.RealityShortId || "";
    if ($("realityFlow")) $("realityFlow").value = p.Flow || "";
    refreshTransportFields(p.Network, p.Security);
    refreshDropdowns();
    refreshSniBoxes();
    $("error").textContent = "";
  } catch (e) {
    if (generation === importGeneration && $("link").value.trim() === link)
      $("error").textContent = e.message;
  }
}
/* Shows what a WireGuard file says, before it is saved. */
async function readWireguard() {
  const text = $("wgConfig").value.trim(), generation = ++importGeneration;
  const summary = $("wgSummary");
  summary.className = "notice";
  summary.textContent = "";
  if (!text) return;
  try {
    const p = await api("import", { link: text });
    if (generation !== importGeneration) return;
    // A link becomes the file it stands for.
    if (/^(wireguard|wg):/i.test(text)) $("wgConfig").value = p.WireGuardConfig;
    if (p.Name && !$("profileName").value.trim()) $("profileName").value = p.Name;
    summary.className = "notice success";
    summary.textContent = `✓ Server ${p.Address}:${p.Port}. ${(p.Warnings || []).join(" ")}`.trim();
  } catch (error) {
    if (generation !== importGeneration) return;
    summary.className = "notice error";
    summary.textContent = error.message;
  }
}
$("wgConfig").addEventListener("input", () => {
  clearTimeout(importTimer);
  importTimer = setTimeout(readWireguard, 300);
});
$("chooseWgFile").onclick = () => $("wgFile").click();
$("wgFile").onchange = async () => {
  const file = $("wgFile").files?.[0];
  $("wgFile").value = "";
  if (!file) return;
  try {
    const input = await TunnelNestProfileInput.readFile(file);
    if (input.kind !== "wireguard") throw new Error("This file has no WireGuard settings.");
    $("wgConfig").value = input.value;
    if (!$("profileName").value.trim()) $("profileName").value = file.name.replace(/\.[a-z]+$/i, "");
    editorUserEdited = true;
    await readWireguard();
  } catch (error) {
    $("wgSummary").className = "notice error";
    $("wgSummary").textContent = error.message;
  }
};
$("sni").addEventListener("input", () => {
  sniOverride = true;
});
$("link").addEventListener("input", () => {
  importGeneration++;
  sniOverride = false;
  vmessDirty = false;
  $("vmessFields").hidden = true;
  clearTimeout(importTimer);
  $("sni").value = "";
  importedSni = "";
  $("profile").textContent = "";
  refreshTransportFields("", "");
  $("wsHost").value = "";
  $("wsPath").value = "";
  importTimer = setTimeout(readProfile, 300);
});

function applyArgs(values) {
  importGeneration++;
  sniOverride = values.includes("-v2ray-sni");
  values = TunnelNestProfileOptions.normalize(values);
  editorOriginalArgs = [...values];
  clearTimeout(importTimer);
  $("connection").reset();
  $("pinMode").value = "auto";
  $("sshPinMode").value = "auto";
  vmessDirty = false;
  $("vmessFields").hidden = true;
  $("profile").textContent = "";
  refreshTransportFields("", "");
  const take = (flag) => {
    const i = values.indexOf(flag);
    return i >= 0 ? values[i + 1] || "" : "";
  };
  const mode = take("-mode");
  if (mode) $("mode").value = mode;
  $("wgConfig").value = take("-wg-config");
  $("wgSni").value = take("-wg-sni");
  $("wgSummary").textContent = "";
  const link = take("-v2ray-link");
  if (link) $("link").value = link;
  const sni = take("-v2ray-sni");
  $("sni").value = sni;
  importedSni = "";
  const pin = take("-v2ray-cert-sha256");
  if (pin) {
    $("pinMode").value = ["auto", "none", "insecure"].includes(pin)
      ? pin
      : "manual";
    $("pin").value = $("pinMode").value === "manual" ? pin : "";
  }
  $("socks").value = take("-socks-port") || DEFAULT_SOCKS_PORT;
  $("pac").value = take("-pac-port") || $("pac").value;
  const sshPin = take("-ssh-cert-sha256");
  if (sshPin) {
    $("sshPinMode").value = ["auto", "none", "insecure"].includes(sshPin)
      ? sshPin
      : "manual";
    $("sshPin").value = $("sshPinMode").value === "manual" ? sshPin : "";
  }
  $("sshPort").value = take("-P") || $("sshPort").value;
  const fields = [
    ["-H", "host"],
    ["-u", "username"],
    ["-p", "password"],
    ["-S", "sshSNI"],
    ["-ssh-host-key", "hostKey"],
    ["-ssh-known-hosts", "knownHosts"],
    ["-tls-ca", "tlsCA"],
    ["-proxy", "proxy"],
    ["-payload-file", "payloadFile"],
  ];
  for (const [flag, id] of fields) {
    const value = take(flag);
    if (value) $(id).value = value;
  }
  $("tun").checked = values.includes("-tun");
  $("sshTOFU").checked = TunnelNestProfileOptions.withSessionTrustDefault(
    values,
  ).includes("-ssh-trust-on-first-use");
  $("sshIPv4Only").checked = values.includes("-ssh-ipv4-only");
  $("corePath").value = take("-v2ray-binary");
  $("tunPath").value = take("-tun-binary");
  const stage = take("-payload-stage");
  if (stage) $("payloadStage").value = stage;
  $("sshTrustDetails").open = !!(
    $("hostKey").value ||
    $("knownHosts").value ||
    $("sshTOFU").checked
  );
  setMode();
  $("pinMode").dispatchEvent(new Event("change"));
  $("sshPinMode").dispatchEvent(new Event("change"));
  if (link) readProfile();
  refreshDropdowns();
}
function showProfiles() {
  if ($("connectionView").open) $("connectionView").close();
}
function showEditor() {
  if (savedProfiles.find((p) => p.id === currentProfileId)?.locked) return;
  $("editorTitle").textContent = editorTitle();
  $("importInstead").hidden = !!currentProfileId;
  refreshSniBoxes();
  refreshDropdowns();
  updateCredentialWarning();
  const wasOpen = $("connectionView").open;
  if (!wasOpen) {
    openDialog($("connectionView"),
      currentProfileId ? "profileName" : { ssh: "host", xray: "link", wireguard: "wgConfig" }[$("mode").value]);
  }
  captureEditorBaseline();
}
async function newProfile(mode = "xray") {
  if (editorHasChanges() && !(await confirmDiscardEditor())) return;
  $("tunAddress4").value = "172.30.111.1/30";
  $("tunAddress6").value = "fdfe:dcba:9876::1/126";
  $("tunStack").value = "auto";
  $("tunMTU").value = "1500";
  $("sshPoolSize").value = "2";
  $("tunDnsServer").value = "1.1.1.1";
  if ($("tunDnsServer2")) $("tunDnsServer2").value = "9.9.9.9";
  if ($("blockDoh")) $("blockDoh").checked = false;
  if ($("preTunKillSwitch")) $("preTunKillSwitch").checked = false;
  if ($("healthProbeBudget")) $("healthProbeBudget").value = "5";
  if ($("profileGroup")) $("profileGroup").value = "";
  if ($("profileFavorite")) $("profileFavorite").checked = false;
  if ($("sshKeyFile")) $("sshKeyFile").value = "";
  if ($("sshKeyPassphrase")) $("sshKeyPassphrase").value = "";
  if ($("sshLegacyAlgorithms")) $("sshLegacyAlgorithms").checked = true;
  $("xrayLogLevel").value = "info";
  $("verifiedObservedKey").checked = false;
  importGeneration++;
  sniOverride = false;
  $("routingRules").value = "";
  $("bypassLan").checked = false;
  $("routingDetails").open = false;
  $("sshTrustDetails").open = false;
  editorOriginalArgs = [];
  clearTimeout(importTimer);
  currentProfileId = 0;
  $("connection").reset();
  // New servers start with Compatibility: it sends only the SNI host, so it
  // also connects where the network blocks the server's real name. Saved
  // servers keep their own choice (applyArgs).
  $("pinMode").value = "insecure";
  $("sshPinMode").value = "insecure";
  $("mode").value = mode;
  $("blockQuic").checked = false;
  $("healthTimeout").value = "20";
  $("sshTOFU").checked = true;
  $("profileName").value = "";
  $("profile").textContent = "";
  $("wgSummary").textContent = "";
  refreshTransportFields("", "");
  $("wsHost").value = "";
  $("wsPath").value = "";
  importedSni = "";
  vmessDirty = false;
  $("vmessFields").hidden = true;
  $("error").textContent = "";
  if ($("sessionOnly")) $("sessionOnly").checked = false;
  showTrustWarnings("editorTrustWarning", null);
  clearEditorValidation();
  setMode();
  $("pinMode").dispatchEvent(new Event("change"));
  $("sshPinMode").dispatchEvent(new Event("change"));
  showEditor();
}

/* ---------- editor validation, dirty guard, session-only copy ---------- */
function linkFragmentName(link) {
  const text = String(link || "").trim();
  const hash = text.indexOf("#");
  if (hash < 0 || hash === text.length - 1) return "";
  try { return decodeURIComponent(text.slice(hash + 1)).trim().slice(0, 80); }
  catch { return text.slice(hash + 1).trim().slice(0, 80); }
}
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
function validateEditorValues(values) {
  const errors = {};
  const port = (value) => {
    const n = Number(value);
    return Number.isInteger(n) && n >= 1 && n <= 65535;
  };
  if (String(values.profileName || "").trim().length > 80)
    errors.profileName = "The name must be 80 characters or fewer.";
  if (values.mode === "ssh") {
    if (!String(values.host || "").trim())
      errors.host = "Server host is required.";
    if (!port(values.sshPort))
      errors.sshPort = "SSH port must be a whole number between 1 and 65535.";
    if (values.username !== undefined && !String(values.username || "").trim())
      errors.username = "SSH username is required.";
    // Key-only SSH is valid: a password is required only without a key file.
    if (values.password !== undefined &&
        !String(values.password || "") &&
        !String(values.sshKeyFile || "").trim())
      errors.password = "Enter a password or an SSH key file.";
    if ([values.sshKeepaliveInterval, values.sshKeepaliveMax,
         values.sshInactivityTimeout].some((v) => String(v ?? "").trim())) {
      const keepaliveError = TunnelNestProfileOptions.validateKeepalive({
        interval: values.sshKeepaliveInterval,
        max: values.sshKeepaliveMax,
        inactivity: values.sshInactivityTimeout,
      });
      if (keepaliveError) errors.sshInactivityTimeout = keepaliveError;
    }
  } else if (values.mode === "wireguard") {
    if (!String(values.wgConfig || "").trim())
      errors.wgConfig = "Paste the WireGuard settings or choose the .conf file.";
  } else {
    const link = String(values.link || "").trim();
    if (!link) errors.link = "Paste a vmess, vless, trojan, ss, hysteria2 or tuic link.";
    else if (!/^(vmess|vless|trojan|ss|hysteria2|hy2|tuic):\/\//i.test(link))
      errors.link = "Link must start with vmess://, vless://, trojan://, ss://, hysteria2:// or tuic://.";
    if (values.vmessVisible) {
      if (!String(values.vmessAddress || "").trim())
        errors.vmessAddress = "VMess address is required.";
      if (!port(values.vmessPort))
        errors.vmessPort = "VMess port must be a whole number between 1 and 65535.";
      if (!UUID_PATTERN.test(String(values.vmessUUID || "").trim()))
        errors.vmessUUID = "User ID must be a UUID (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx).";
    }
  }
  if (values.socks !== undefined && values.socks !== "" && !port(values.socks))
    errors.socks = "SOCKS port must be between 1 and 65535.";
  const pac = Number(values.pac);
  if (values.pac !== undefined && values.pac !== "" &&
      !(Number.isInteger(pac) && pac >= 0 && pac <= 65535))
    errors.pac = "PAC port must be between 0 and 65535.";
  return errors;
}
function fieldErrorElement(id) {
  let el = document.getElementById?.("error-" + id);
  if (!el && document.createElement) {
    el = document.createElement("p");
    el.id = "error-" + id;
    el.className = "fieldError";
    const input = $(id);
    input?.parentElement?.append?.(el);
    if (input?.setAttribute) input.setAttribute("aria-describedby", el.id);
  }
  return el;
}
function clearEditorValidation() {
  for (const id of ["profileName", "host", "sshPort", "username", "password", "link", "wgConfig", "vmessAddress",
                    "vmessPort", "vmessUUID", "socks", "pac", "sshInactivityTimeout"]) {
    const input = document.getElementById?.(id);
    input?.removeAttribute?.("aria-invalid");
    const el = document.getElementById?.("error-" + id);
    if (el) { el.textContent = ""; el.hidden = true; }
  }
}
function validateEditor({ focus = true } = {}) {
  const errors = validateEditorValues({
    mode: $("mode").value,
    profileName: $("profileName").value,
    host: $("host").value, sshPort: $("sshPort").value,
    username: $("username")?.value, password: $("password")?.value,
    sshKeyFile: $("sshKeyFile")?.value,
    sshKeepaliveInterval: $("sshKeepaliveInterval")?.value,
    sshKeepaliveMax: $("sshKeepaliveMax")?.value,
    sshInactivityTimeout: $("sshInactivityTimeout")?.value,
    link: $("link").value,
    wgConfig: $("wgConfig").value,
    vmessVisible: !$("vmessFields").hidden,
    vmessAddress: $("vmessAddress").value, vmessPort: $("vmessPort").value,
    vmessUUID: $("vmessUUID").value,
    socks: $("socks").value, pac: $("pac").value,
  });
  clearEditorValidation();
  const ids = Object.keys(errors);
  for (const id of ids) {
    $(id)?.setAttribute?.("aria-invalid", "true");
    const el = fieldErrorElement(id);
    if (el) { el.textContent = errors[id]; el.hidden = false; }
  }
  if (!ids.length && !focus) $("error").textContent = "";
  if (ids.length) {
    $("error").textContent = "Fix the highlighted fields: " + errors[ids[0]];
    if (focus && typeof revealEditorField === "function") revealEditorField(ids[0]);
    else if (focus) $(ids[0])?.focus?.({ preventScroll: true });
  }
  return errors;
}
let editorBaseline = null;
let editorUserEdited = false;
function editorSnapshot() {
  const form = document.getElementById?.("connection");
  const fields = form?.querySelectorAll?.("input, textarea, select") || [];
  const values = {};
  fields.forEach?.((field) => {
    if (!field.id) return;
    values[field.id] = field.type === "checkbox" ? !!field.checked : field.value;
  });
  // Fallback for fixtures without a real form tree.
  if (!Object.keys(values).length)
    for (const id of ["profileName", "mode", "host", "sshPort", "username",
                      "password", "link", "sessionOnly"])
      if (document.getElementById?.(id))
        values[id] = $(id).type === "checkbox" ? !!$(id).checked : $(id).value;
  return JSON.stringify(values);
}
function updateEditorDirtyIndicator() {
  const dot = document.getElementById?.("editorDirty");
  if (dot) dot.hidden = !isEditorDirty();
}
function captureEditorBaseline() {
  editorBaseline = editorSnapshot();
  editorUserEdited = false;
  updateEditorDirtyIndicator();
}
function isEditorDirty() {
  // Programmatic import fills (readProfile) must not count as edits:
  // only real input/change events arm the guard.
  return editorUserEdited && editorBaseline !== null &&
    editorSnapshot() !== editorBaseline;
}
function editorHasChanges() {
  return !!$("connectionView").open && isEditorDirty();
}
async function confirmDiscardEditor() {
  if (!isEditorDirty()) return true;
  const discard = await askUser({
    title: "Discard your changes?",
    text: "The changes to this server are not saved yet.",
    yes: "Discard changes", no: "Keep editing", danger: true,
  });
  if (discard) editorBaseline = null; // so it is asked only once
  return discard;
}
async function requestCloseEditor() {
  if (!(await confirmDiscardEditor())) return false;
  editorBaseline = null;
  closeDialog($("connectionView"));
  showProfiles();
  return true;
}
function updateCredentialWarning() {
  const box = document.getElementById?.("credentialSaveWarning");
  if (!box) return;
  const sessionOnly = !!document.getElementById?.("sessionOnly")?.checked;
  box.textContent = sessionOnly
    ? "Session only: the login stays in memory and is not written to disk. You enter it again after a restart."
    : "The login is saved on this device, readable for anyone who uses your account. To avoid that, choose “Session only” under Security.";
  box.dataset.kind = sessionOnly ? "info" : "warning";
}
try {
  for (const eventName of ["input", "change"])
    document.getElementById?.("connection")?.addEventListener?.(eventName, () => {
      editorUserEdited = true;
      updateEditorDirtyIndicator();
    });
  document.getElementById?.("sessionOnly")?.addEventListener?.("change", updateCredentialWarning);
  document.getElementById?.("connectionView")?.addEventListener?.("cancel", (event) => {
    if (!isEditorDirty()) { editorBaseline = null; return; }
    event.preventDefault();
    requestCloseEditor();
  });
} catch {}
