"use strict";

/**
 * Editor sections, usage presets and the pre-save test.
 * The form keeps all its fields; sections only decide which are shown.
 */
const EDITOR_SECTIONS = ["basic", "security", "advanced"];
/* Everything not listed here is basic. Values are field ids. */
const SECURITY_FIELDS = [
  "sshTrustDetails", "observedKeyPanel", "sshPinMode", "sshInsecureNotice", "sshManualPin",
  "sshKeyFile", "sshKeyPassphrase", "sshLegacyAlgorithms", "tlsCA", "tlsVersion",
  "sni", "pinMode", "insecureNotice", "manualPin", "blockDoh", "preTunKillSwitch", "requireExitIp",
];
const ADVANCED_FIELDS = [
  "sshAdvanced", "editorMore", "tunSettings", "routingDetails", "coreSettings",
];

/* Tested starting points for the settings that shape SSH speed and recovery. */
const USAGE_PRESETS = {
  balanced: { sshPoolSize: "2", sshWindowKib: "0", socksEarlyReply: false, sshKeepaliveInterval: "15", sshKeepaliveMax: "5", sshInactivityTimeout: "90" },
  realtime: { sshPoolSize: "4", sshWindowKib: "1024", socksEarlyReply: true, sshKeepaliveInterval: "10", sshKeepaliveMax: "3", sshInactivityTimeout: "45" },
  downloads: { sshPoolSize: "3", sshWindowKib: "8192", socksEarlyReply: false, sshKeepaliveInterval: "15", sshKeepaliveMax: "5", sshInactivityTimeout: "90" },
  unstable: { sshPoolSize: "2", sshWindowKib: "1024", socksEarlyReply: false, sshKeepaliveInterval: "15", sshKeepaliveMax: "8", sshInactivityTimeout: "180" },
};
function usagePresetFor(values) {
  const match = Object.entries(USAGE_PRESETS).find(([, preset]) =>
    Object.entries(preset).every(([id, value]) => String(values[id]) === String(value)));
  return match ? match[0] : "custom";
}
function usageFieldValues() {
  return Object.fromEntries(Object.keys(USAGE_PRESETS.balanced).map((id) => {
    const field = document.getElementById(id);
    return [id, field?.type === "checkbox" ? !!field.checked : field?.value ?? ""];
  }));
}
function syncUsagePreset() {
  const select = document.getElementById("usagePreset");
  if (!select) return;
  select.value = usagePresetFor(usageFieldValues());
  try { globalThis.TunnelNestDropdowns?.refresh?.(); } catch {}
}
function applyUsagePreset(name) {
  const preset = USAGE_PRESETS[name];
  if (!preset) return;
  for (const [id, value] of Object.entries(preset)) {
    const field = document.getElementById(id);
    if (!field) continue;
    if (field.type === "checkbox") field.checked = value;
    else field.value = value;
  }
  syncKeepalivePreset();
}

function fieldBlock(id) {
  const field = document.getElementById(id);
  return field?.closest?.("label") || field;
}
/* A container is shown in every section that one of its fields belongs to. */
function tagEditorSections() {
  const tag = (el, section) => {
    if (!el?.dataset) return;
    const current = new Set((el.dataset.sections || "").split(" ").filter(Boolean));
    current.add(section);
    el.dataset.sections = [...current].join(" ");
  };
  for (const id of ADVANCED_FIELDS) tag(document.getElementById(id), "advanced");
  for (const id of SECURITY_FIELDS) {
    const block = fieldBlock(id);
    if (!block) continue;
    if (block.dataset) block.dataset.sections = "security";
    for (let parent = block.parentElement; parent && parent.id !== "connection"; parent = parent.parentElement)
      if (parent.tagName === "DETAILS") {
        tag(parent, "security");
        // Siblings that stay behind belong to the container's own section.
        for (const child of parent.children)
          if (child.tagName !== "SUMMARY" && !child.dataset.sections) child.dataset.sections = "advanced";
      }
  }
}
function showEditorSection(section, focus = false) {
  const form = document.getElementById("connection");
  if (!form?.dataset || !EDITOR_SECTIONS.includes(section)) return;
  form.dataset.view = section;
  for (const tab of document.querySelectorAll("[data-editor-section]")) {
    const selected = tab.dataset.editorSection === section;
    tab.setAttribute("aria-selected", String(selected));
    tab.classList.toggle("selected", selected);
    tab.tabIndex = selected ? 0 : -1;
    if (selected && focus) tab.focus();
  }
  if (section === "security")
    for (const id of ["sshTrustDetails", "sshAdvanced"]) if (document.getElementById(id)) $(id).open = true;
}
/* Opens the section that holds a field, then focuses the field. */
function revealEditorField(id) {
  const field = document.getElementById(id);
  if (!field) return;
  let section = "basic";
  for (let el = field; el && el.id !== "connection"; el = el.parentElement) {
    if (el.tagName === "DETAILS") el.open = true;
    if (el.dataset?.sections && section === "basic") section = el.dataset.sections.split(" ")[0];
  }
  showEditorSection(section);
  field.scrollIntoView?.({ block: "center" });
  field.focus?.({ preventScroll: true });
}

function describeTest(result) {
  if (result?.ok) {
    const time = `${Math.round(result.ms)} ms`;
    if (result.level === "signed_in") return { kind: "success", text: `Signed in successfully in ${time}.` };
    return { kind: "success", text: `The server answers (${time}). Your ID or password is only checked when you connect.` };
  }
  const advice = FAILURE_ADVICE[result?.errorCode];
  return { kind: "error", text: advice?.text || result?.error || "The test failed.", field: advice?.field };
}
let testRunning = false;
async function testConnection() {
  if (testRunning || Object.keys(validateEditor()).length) return;
  const button = $("testConnection"), output = $("testResult"), key = $("testKey");
  testRunning = button.disabled = true;
  button.textContent = "Testing…";
  key.hidden = true;
  output.className = "notice";
  output.textContent = "Contacting the server…";
  try {
    const result = await api("profiles/test", { args: args() });
    const { kind, text } = describeTest(result);
    output.className = "notice " + kind;
    output.textContent = text;
    // Offer to pin the key the user just saw, instead of trusting blindly
    // at every connection.
    const fingerprint = result?.fingerprint || result?.untrustedFingerprint;
    if (fingerprint && !$("hostKey").value.trim() && result?.trust !== "verified_known_hosts") {
      key.hidden = false;
      $("testFingerprint").textContent = fingerprint;
    }
  } catch (error) {
    output.className = "notice error";
    output.textContent = error.message || String(error);
  } finally {
    testRunning = button.disabled = false;
    button.textContent = "Test connection";
  }
}
function trustTestedKey() {
  $("hostKey").value = $("testFingerprint").textContent;
  $("sshTOFU").checked = false;
  $("testKey").hidden = true;
  $("testResult").textContent = "Key added. Save the profile to refuse any other key from now on.";
  editorUserEdited = true;
  updateEditorDirtyIndicator();
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = { USAGE_PRESETS, usagePresetFor };
} else {
  tagEditorSections();
  const tabs = [...document.querySelectorAll("[data-editor-section]")];
  tabs.forEach((tab, index) => {
    tab.addEventListener("click", () => showEditorSection(tab.dataset.editorSection));
    tab.addEventListener("keydown", (event) => {
      const step = { ArrowRight: 1, ArrowLeft: -1 }[event.key];
      if (!step) return;
      event.preventDefault();
      showEditorSection(tabs[(index + step + tabs.length) % tabs.length].dataset.editorSection, true);
    });
  });
  const preset = document.getElementById("usagePreset");
  preset?.addEventListener?.("change", () => applyUsagePreset(preset.value));
  // Keepalive fields report through syncKeepalivePreset.
  for (const id of ["sshPoolSize", "sshWindowKib", "socksEarlyReply"])
    document.getElementById(id)?.addEventListener?.("change", syncUsagePreset);
  if (document.getElementById("testConnection")) {
    $("testConnection").onclick = testConnection;
    $("trustTestedKey").onclick = trustTestedKey;
  }
  // Check fields as they are left, not only when saving.
  document.getElementById("connection")?.addEventListener?.("focusout", (event) => {
    if (event.target?.getAttribute?.("aria-invalid") === "true") validateEditor({ focus: false });
  });
  showEditorSection("basic");
}
