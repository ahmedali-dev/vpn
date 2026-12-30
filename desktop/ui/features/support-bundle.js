"use strict";

/**
 * Support bundle + log retention (Phase 3), in Settings.
 * Build preview lists the bundle's files with sizes; clicking a file
 * shows its redacted text. Upload happens only on the explicit Upload
 * click, to the endpoint the user typed, via tunnel or direct as
 * chosen. The token is a password field held only in memory/DOM — it
 * is never written to localStorage, prefs, or anywhere else.
 */
let supportBundleId = "";
let supportBundleBusy = false;

function supportStatus(message) {
  const el = document.getElementById?.("supportBundleStatus");
  if (el) el.textContent = message;
}
function supportSize(bytes) {
  return (typeof formatBytes === "function" && formatBytes(bytes)) ||
    (Number.isFinite(Number(bytes)) ? `${bytes} B` : "—");
}
async function buildSupportBundlePreview() {
  if (supportBundleBusy) return;
  supportBundleBusy = true;
  const button = document.getElementById?.("buildSupportBundle");
  if (button) button.disabled = true;
  supportStatus("Building redacted support bundle preview…");
  try {
    const data = await api("support-bundle/preview", {});
    supportBundleId = data?.bundleId || "";
    const files = Array.isArray(data?.files) ? data.files : [];
    const list = document.getElementById?.("supportBundleFiles");
    if (list) {
      list.replaceChildren?.();
      for (const file of files) {
        const item = document.createElement("li");
        const open = document.createElement("button");
        open.type = "button";
        open.className = "secondary supportBundleFile";
        open.textContent = `${file.name} · ${supportSize(file.size)}`;
        open.onclick = () => previewSupportBundleFile(file.name);
        item.append(open);
        list.append(item);
      }
      list.hidden = !files.length;
    }
    const preview = document.getElementById?.("supportBundlePreview");
    if (preview) {
      preview.hidden = true;
      preview.textContent = "";
    }
    supportStatus(files.length
      ? `Bundle ready: ${files.length} file(s), ${supportSize(data?.totalSize)} total. Click a file to inspect its redacted contents before uploading.`
      : "Bundle preview returned no files.");
  } catch (error) {
    supportStatus("Support bundle preview failed: " + error.message);
  } finally {
    supportBundleBusy = false;
    if (button) button.disabled = false;
  }
}
async function previewSupportBundleFile(name) {
  if (!supportBundleId) { supportStatus("Build the bundle preview first."); return; }
  supportStatus(`Loading redacted preview of ${name}…`);
  try {
    const path = "support-bundle/file?bundleId=" +
      encodeURIComponent(supportBundleId) + "&name=" + encodeURIComponent(name);
    const text = await apiText(path);
    const preview = document.getElementById?.("supportBundlePreview");
    if (preview) {
      preview.textContent = text;
      preview.hidden = false;
    }
    supportStatus(`Showing redacted ${name}. Review it before uploading.`);
  } catch (error) {
    supportStatus("Could not load that bundle file: " + error.message);
  }
}
async function refreshSupportUploadStatus() {
  try {
    const data = await api("support-bundle/upload-status");
    if (data?.state && data.state !== "idle")
      supportStatus(`Upload ${data.state}` +
        (data.message ? `: ${data.message}` : "") +
        (data.size !== undefined && data.size !== null
          ? ` (${supportSize(data.size)})` : ""));
    return data;
  } catch {
    return null; // status endpoint may not exist yet; stay quiet
  }
}
async function uploadSupportBundle() {
  if (supportBundleBusy) return;
  if (!supportBundleId) {
    supportStatus("Build the bundle preview first, review its files, then upload.");
    return;
  }
  const endpoint = document.getElementById?.("supportBundleEndpoint")?.value.trim() || "";
  const tokenInput = document.getElementById?.("supportBundleToken");
  const token = tokenInput?.value || "";
  const route = document.querySelector?.(
    'input[name="supportBundleRoute"]:checked')?.value || "tunnel";
  if (!endpoint) { supportStatus("Enter the upload endpoint first."); return; }
  supportBundleBusy = true;
  const button = document.getElementById?.("uploadSupportBundle");
  if (button) button.disabled = true;
  supportStatus(`Uploading support bundle ${route === "tunnel" ? "via the tunnel" : "directly"}…`);
  try {
    const data = await api("support-bundle/upload", {
      bundleId: supportBundleId,
      endpoint,
      token,
      viaTunnel: route === "tunnel",
    });
    supportStatus(`Upload ${data?.state || "submitted"}` +
      (data?.size !== undefined && data?.size !== null
        ? ` (${supportSize(data.size)})` : "") + ".");
    await refreshSupportUploadStatus();
  } catch (error) {
    supportStatus("Support bundle upload failed: " + error.message);
  } finally {
    supportBundleBusy = false;
    if (button) button.disabled = false;
    // Never keep the token around after an attempt.
    if (tokenInput) tokenInput.value = "";
  }
}

/* Log retention: GET/POST settings/log-retention {maxFileMib,maxFiles}. */
function retentionStatus(message) {
  const el = document.getElementById?.("logRetentionStatus");
  if (el) el.textContent = message;
}
async function loadLogRetention() {
  try {
    const data = await api("settings/log-retention");
    const mib = document.getElementById?.("logRetentionMaxFileMib");
    const files = document.getElementById?.("logRetentionMaxFiles");
    if (mib && data?.maxFileMib !== undefined) mib.value = data.maxFileMib;
    if (files && data?.maxFiles !== undefined) files.value = data.maxFiles;
  } catch (error) {
    retentionStatus("Log retention unavailable: " + error.message);
  }
}
async function saveLogRetention() {
  const maxFileMib = Number(document.getElementById?.("logRetentionMaxFileMib")?.value);
  const maxFiles = Number(document.getElementById?.("logRetentionMaxFiles")?.value);
  if (!Number.isFinite(maxFileMib) || maxFileMib <= 0 ||
      !Number.isInteger(maxFiles) || maxFiles < 1) {
    retentionStatus("Enter a positive max file size (MiB) and a whole number of files (at least 1).");
    return;
  }
  try {
    const data = await api("settings/log-retention", { maxFileMib, maxFiles });
    retentionStatus(`Log retention saved: up to ${data?.maxFiles ?? maxFiles} file(s) of ${data?.maxFileMib ?? maxFileMib} MiB each.`);
  } catch (error) {
    retentionStatus("Could not save log retention: " + error.message);
  }
}
{
  const wire = (id, handler) => {
    const el = document.getElementById?.(id);
    if (el && !el.dataset?.supportWired) {
      if (el.dataset) el.dataset.supportWired = "1";
      el.addEventListener?.("click", handler);
    }
  };
  wire("buildSupportBundle", buildSupportBundlePreview);
  wire("uploadSupportBundle", uploadSupportBundle);
  wire("saveLogRetention", saveLogRetention);
  // Refresh retention + upload state whenever Settings opens.
  const settingsNav = document.getElementById?.("settingsNav");
  if (settingsNav && !settingsNav.dataset?.supportWired) {
    if (settingsNav.dataset) settingsNav.dataset.supportWired = "1";
    settingsNav.addEventListener?.("click", () => {
      loadLogRetention();
      refreshSupportUploadStatus();
      if (typeof TunnelNestThemes !== "undefined") TunnelNestThemes.wireThemeSettings();
    });
  }
}
