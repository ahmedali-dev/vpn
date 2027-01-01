"use strict";

/**
 * Profile sharing and import controller.
 * Handles code/file/QR export, optional share passwords, dropped content and validated shared-profile import.
 */
let sharingProfileId = 0,
  shareGeneration = 0,
  shareFormat = "",
  sharingName = "";
const validSharePrefix = (code) => /^TN(?:1|2|2P)\./.test(code);
const protectedShare = (code) =>
  code.startsWith("TN1.") || code.startsWith("TN2P.");
function clearShareResult() {
  for (const id of [
    "shareCodePanel",
    "shareQRPanel",
    "copyShare",
    "saveShareFile",
    "saveShareQR",
  ])
    $(id).hidden = true;
  $("shareOutput").value = "";
  $("shareSize").textContent = "";
  $("copyShare").disabled = true;
}
function renderShareResult() {
  const code = $("shareOutput").value;
  for (const id of [
    "shareCodePanel",
    "shareQRPanel",
    "copyShare",
    "saveShareFile",
    "saveShareQR",
  ])
    $(id).hidden = true;
  if (!code) return;
  $("shareSize").textContent =
    code.length +
    " characters · " +
    (protectedShare(code) ? "password-protected" : "no password");
  if (shareFormat === "code") {
    $("shareCodePanel").hidden = false;
    $("copyShare").hidden = false;
    $("copyShare").disabled = false;
  } else if (shareFormat === "qr") {
    TunnelNestQR.paint(code, $("shareQR"));
    $("shareQRPanel").hidden = false;
    $("saveShareQR").hidden = false;
  } else if (shareFormat === "file") {
    $("saveShareFile").hidden = false;
  }
}
function chooseShareFormat(format) {
  shareGeneration++;
  shareFormat = format;
  $("createShare").disabled = false;
  $("shareSettings").hidden = false;
  document
    .querySelectorAll("[data-share-format]")
    .forEach((b) =>
      b.setAttribute("aria-pressed", String(b.dataset.shareFormat === format)),
    );
  $("createShare").textContent = {
    qr: "Generate QR code",
    file: "Create profile file",
    code: "Create compact code",
  }[format];
  $("shareStatus").textContent = "";
  try {
    renderShareResult();
  } catch (error) {
    $("shareStatus").className = "notice error";
    $("shareStatus").textContent = error.message;
  }
}
function openShare(profile, returnFocus) {
  sharingProfileId = profile.id;
  sharingName = profile.name;
  shareGeneration++;
  shareFormat = "";
  $("sharingProfileName").textContent = profile.name;
  $("sharePassword").value = "";
  $("shareStatus").textContent = "";
  $("shareSettings").hidden = true;
  $("shareProtection").textContent =
    "Without a password, anyone holding the code, QR, or file can import the credentials.";
  clearShareResult();
  document
    .querySelectorAll("[data-share-format]")
    .forEach((b) => b.setAttribute("aria-pressed", "false"));
  if (returnFocus) dialogReturnFocus.set($("shareDialog"), returnFocus);
  openDialog($("shareDialog"),
    document.querySelector?.("[data-share-format]"));
}
document
  .querySelectorAll("[data-share-format]")
  .forEach(
    (button) =>
      (button.onclick = () => chooseShareFormat(button.dataset.shareFormat)),
  );
$("closeShare").onclick = () => closeDialog($("shareDialog"));
$("shareDialog").addEventListener("close", () => {
  shareGeneration++;
  $("sharePassword").value = "";
  clearShareResult();
});
$("sharePassword").addEventListener("input", () => {
  shareGeneration++;
  clearShareResult();
  $("createShare").disabled = false;
  $("shareStatus").textContent = "";
  $("shareProtection").textContent = $("sharePassword").value
    ? "Password protection will be applied. Send the password separately."
    : "Without a password, anyone holding the code, QR, or file can import the credentials.";
});
function downloadShareBlob(blob, filename) {
  const url = URL.createObjectURL(blob),
    link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
async function saveShareExport(format) {
  const code = $("shareOutput").value;
  if (!code) return;
  const name =
    sharingName.replace(/[<>:"/\\|?*\x00-\x1f]/g, "-").slice(0, 80) ||
    "profile";
  const request =
    format === "qr"
      ? { format, name, image: $("shareQR").toDataURL("image/png") }
      : { format: "profile", name, code };
  if (window.tunnelDesktop?.saveShareFile) {
    const saved = await window.tunnelDesktop.saveShareFile(request);
    $("shareStatus").textContent = saved.cancelled
      ? "Save cancelled."
      : "Saved " + saved.filename + ".";
  } else {
    if (format === "qr") {
      const blob = await new Promise((resolve) =>
        $("shareQR").toBlob(resolve, "image/png"),
      );
      if (!blob) throw new Error("Could not create QR image");
      downloadShareBlob(blob, "TunnelNest-" + name + "-QR.png");
    } else
      downloadShareBlob(
        new Blob([code + "\n"], { type: "text/plain;charset=utf-8" }),
        "TunnelNest-" + name + ".tnprofile",
      );
    $("shareStatus").textContent = "Download started.";
  }
}
$("shareForm").onsubmit = async (event) => {
  event.preventDefault();
  if (!shareFormat) return;
  const generation = ++shareGeneration;
  $("createShare").disabled = true;
  clearShareResult();
  $("shareStatus").className = "notice";
  $("shareStatus").textContent = "Creating compact share…";
  try {
    const result = await api("profiles/share", {
      id: sharingProfileId,
      password: $("sharePassword").value,
    });
    if (generation !== shareGeneration || !$("shareDialog").open) return;
    $("shareOutput").value = result.code;
    renderShareResult();
    $("shareStatus").textContent = protectedShare(result.code)
      ? "Ready to share. Send the password separately."
      : "Ready to share. This export has no password protection.";
    if (shareFormat === "file") await saveShareExport("profile");
  } catch (error) {
    if (generation === shareGeneration) {
      $("shareStatus").className = "notice error";
      $("shareStatus").textContent = error.message;
    }
  } finally {
    if (generation === shareGeneration) $("createShare").disabled = false;
  }
};
$("copyShare").onclick = async () => {
  try {
    await navigator.clipboard.writeText($("shareOutput").value);
    $("shareStatus").textContent = "Code copied.";
  } catch {
    $("shareOutput").focus();
    $("shareOutput").select();
    $("shareStatus").textContent = "Select and copy the code manually.";
  }
};
for (const [id, format] of [
  ["saveShareFile", "profile"],
  ["saveShareQR", "qr"],
])
  $(id).onclick = async () => {
    try {
      await saveShareExport(format);
    } catch (error) {
      $("shareStatus").className = "notice error";
      $("shareStatus").textContent = error.message;
    }
  };
$("pasteShared").onclick = async () => {
  try {
    $("sharedInput").value = await navigator.clipboard.readText();
    syncSharePassword();
    $("importSharedStatus").textContent =
      "Code pasted. Enter its password only if protected.";
  } catch {
    $("sharedInput").focus();
    $("importSharedStatus").textContent =
      "Paste the code into the field using your keyboard.";
  }
};
$("openShareFile").onclick = () => $("sharedFile").click();
// The password field only appears for password-protected share codes.
function syncSharePassword() {
  const row = $("sharedPasswordRow");
  if (row) row.hidden = !protectedShare($("sharedInput").value.trim());
}
function openImportDialog() {
  syncSharePassword();
  if (!$("importDialog").open) openDialog($("importDialog"), "sharedInput");
  else $("sharedInput").focus?.({ preventScroll: true });
}
function showImportError(error) {
  openImportDialog();
  $("importSharedStatus").className = "notice error";
  $("importSharedStatus").textContent = error.message;
}
async function stageProfileInput(input, name = "Dropped content") {
  if (input.kind === "link") {
    if (editorHasChanges() && !(await confirmDiscardEditor())) return;
    if ($("importDialog").open) closeDialog($("importDialog"));
    newProfile();
    $("mode").value = "xray";
    setMode();
    $("link").value = input.value;
    $("link").dispatchEvent(new Event("input", { bubbles: true }));
    refreshDropdowns();
    $("error").textContent =
      "Protocol link loaded. Review the details and save the profile to import it.";
    return;
  }
  if (input.kind === "wireguard") {
    if (editorHasChanges() && !(await confirmDiscardEditor())) return;
    if ($("importDialog").open) closeDialog($("importDialog"));
    newProfile("wireguard");
    $("wgConfig").value = input.value;
    readWireguard();
    return;
  }
  openImportDialog();
  $("sharedInput").value = input.value;
  syncSharePassword();
  $("sharedPassword").value = "";
  $("importSharedStatus").className = "notice";
  $("importSharedStatus").textContent =
    "Loaded " +
    name +
    ". " +
    (protectedShare(input.value)
      ? "Enter its password, then validate and save."
      : "No password needed. Validate and save to import.");
}
async function loadSharedFile(file) {
  if (!file) return;
  $("sharedInput").value = "";
  $("sharedPassword").value = "";
  $("importSharedStatus").textContent = "Reading profile…";
  try {
    stageProfileInput(await TunnelNestProfileInput.readFile(file), file.name);
  } catch (error) {
    showImportError(error);
  }
}
$("sharedFile").onchange = async () => {
  try {
    await loadSharedFile($("sharedFile").files?.[0]);
  } finally {
    $("sharedFile").value = "";
  }
};
async function handleProfileDrop(event) {
  event.preventDefault();
  event.stopPropagation();
  $("sharedInput").value = "";
  $("sharedPassword").value = "";
  document
    .querySelectorAll(".isDragging")
    .forEach((element) => element.classList.remove("isDragging"));
  try {
    const files = Array.from(event.dataTransfer?.files || []);
    if (files.length > 1)
      throw new Error("Drop one profile file or QR image at a time.");
    if (files.length) {
      await loadSharedFile(files[0]);
      return;
    }
    const text =
      event.dataTransfer?.getData("text/plain") ||
      event.dataTransfer?.getData("text/uri-list") ||
      "";
    stageProfileInput(TunnelNestProfileInput.classify(text));
  } catch (error) {
    showImportError(error);
  }
}
function normalizeBulkReport(result) {
  const list = (value) => Array.isArray(value) ? value : [];
  const count = (value) => Array.isArray(value) ? value.length
    : Number.isFinite(Number(value)) && value !== null && value !== undefined ? Number(value) : 0;
  let imported = list(result?.imported), invalid = list(result?.invalid),
      duplicates = list(result?.duplicates);
  if (Array.isArray(result?.results)) {
    for (const item of result.results) {
      const status = String(item?.status || item?.outcome || "").toLowerCase();
      if (["imported", "saved", "ok", "created"].includes(status)) imported.push(item);
      else if (["duplicate", "duplicates", "skipped"].includes(status)) duplicates.push(item);
      else invalid.push(item);
    }
  }
  const nameOf = (item) => typeof item === "string" ? item
    : item?.name || item?.profile?.name || item?.error || item?.reason || "Unnamed";
  return {
    importedCount: count(result?.importedCount ?? result?.imported) || imported.length,
    invalidCount: count(result?.invalidCount ?? result?.invalid) || invalid.length,
    duplicateCount: count(result?.duplicateCount ?? result?.duplicates) || duplicates.length,
    importedNames: imported.map(nameOf),
    invalidNames: invalid.map(nameOf),
    duplicateNames: duplicates.map(nameOf),
  };
}
function renderBulkReport(result) {
  const report = normalizeBulkReport(result);
  const box = document.getElementById?.("importBulkReport");
  const summary = `Bulk import: ${report.importedCount} imported, ` +
    `${report.invalidCount} invalid, ${report.duplicateCount} duplicate${report.duplicateCount === 1 ? "" : "s"}.`;
  if (box) {
    box.hidden = false;
    box.replaceChildren?.();
    const head = document.createElement("p");
    head.textContent = summary;
    box.append?.(head);
    for (const [label, names] of [["Imported", report.importedNames],
                                  ["Invalid", report.invalidNames],
                                  ["Duplicates", report.duplicateNames]]) {
      if (!names.length) continue;
      const line = document.createElement("p");
      line.textContent = label + ": " + names.join(", ");
      box.append?.(line);
    }
  }
  return { ...report, summary };
}
function looksLikeBulkImport(text) {
  const lines = String(text || "").split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  if (lines.length > 1) return true;
  return /^(vmess|vless|trojan|ss|hysteria2|hy2|tuic|wireguard|wg):\/\//i.test(lines[0] || "");
}
$("importShared").onclick = async () => {
  const code = $("sharedInput").value.trim(),
    password = $("sharedPassword").value;
  const sessionOnly = !!$("importSessionOnly")?.checked;
  $("importSharedStatus").className = "notice";
  showTrustWarnings("importTrustWarning", null);
  const bulkBox = document.getElementById?.("importBulkReport");
  if (bulkBox) bulkBox.hidden = true;
  if (looksLikeBulkImport(code)) {
    $("importShared").disabled = true;
    $("importSharedStatus").textContent = "Importing links…";
    try {
      const result = await api("profiles/bulk-import", { text: code, sessionOnly: !!$("importSessionOnly")?.checked });
      const report = renderBulkReport(result);
      const warnings = showTrustWarnings("importTrustWarning", result);
      profileFilter = "all";
      $("searchProfiles").value = "";
      document.querySelectorAll("[data-filter]").forEach((b) => {
        const active = b.dataset.filter === "all";
        b.classList.toggle("selected", active);
        b.setAttribute?.("aria-pressed", String(active));
      });
      await loadProfiles();
      $("importSharedStatus").className = "notice success";
      $("importSharedStatus").textContent = report.summary +
        " Imported profiles have not been connected." +
        (warnings.length ? " See the trust warning above." : "");
      if (report.importedCount) $("sharedInput").value = "";
      if (typeof showOperationMessage === "function")
        showOperationMessage(report.summary, report.importedCount ? "success" : "info");
    } catch (error) {
      $("importSharedStatus").className = "notice error";
      $("importSharedStatus").textContent = error.message;
    } finally {
      $("importShared").disabled = false;
    }
    return;
  }
  if (
    !validSharePrefix(code) ||
    (protectedShare(code) && password.length < 8)
  ) {
    $("importSharedStatus").className = "notice error";
    $("importSharedStatus").textContent = validSharePrefix(code)
      ? "This code needs its password (at least 8 characters)."
      : "Enter a valid TunnelNest share code or protocol link(s).";
    return;
  }
  $("importShared").disabled = true;
  $("importSharedStatus").textContent = "Checking shared profile…";
  try {
    const saved = await api("profiles/import-shared", { code, password, sessionOnly });
    $("sharedInput").value = "";
    $("sharedPassword").value = "";
    profileFilter = "all";
    $("searchProfiles").value = "";
    document
      .querySelectorAll("[data-filter]")
      .forEach((b) => {
        const active = b.dataset.filter === "all";
        b.classList.toggle("selected", active);
        b.setAttribute?.("aria-pressed", String(active));
      });
    await loadProfiles();
    const warnings = showTrustWarnings("importTrustWarning", saved);
    $("importSharedStatus").className = "notice success";
    $("importSharedStatus").textContent =
      "Saved new profile: " + saved.name + ". It has not been connected." +
      (sessionOnly ? " Credentials are session-only." : "") +
      (warnings.length ? " See the trust warning above." : "");
    if (typeof showOperationMessage === "function" && !warnings.length)
      showOperationMessage(`Imported “${saved.name}”.`, "success");
  } catch (error) {
    $("importSharedStatus").className = "notice error";
    $("importSharedStatus").textContent = error.message;
  } finally {
    $("importShared").disabled = false;
  }
};
