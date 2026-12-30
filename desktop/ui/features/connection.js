"use strict";

/**
 * Connection actions controller.
 * Starts/stops the selected connection and requests elevation for full-device routing through native IPC.
 */
async function startConnection(values) {
  values = TunnelNestProfileOptions.normalize(values);
  if (busy || isRunning()) return;
  lastStartedArgs = [...values];
  latestStatus = null;
  busy = true;
  connectionLogDismissed = false; // show the log, docked, as connecting starts
  connectionLogCompact = true;
  connectionState = "connecting";
  lastLogs = "";
  clearOffset = 0;
  updateDashboard();
  $("logs").textContent = "Starting connection…";
  $("error").textContent = "";
  $("pageError").textContent = "";
  showProfiles();
  renderProfiles();
  try {
    if (
      values.includes("-tun") &&
      !administrator &&
      !helperAvailable &&
      window.tunnelDesktop
    ) {
      $("pageError").textContent =
        "Approve the system administrator prompt to start full-device VPN.";
      await window.tunnelDesktop.connectPrivileged(values);
    } else {
      await api("start", { args: values });
    }
    rememberRecentProfile(activeProfileId);
  } catch (error) {
    connectionState = "error";
    const detail = String(error?.message || error || "Unknown connection error");
    const friendlyError = /password.{0,40}auth|auth.{0,40}password/i.test(detail)
      ? "The SSH server rejected the password. Check the username and password, and confirm that password login is enabled."
      : /host key (is not trusted|mismatch)/i.test(detail)
        ? detail +
          " To continue: edit this profile, open Trusted SSH fingerprint, and either paste the fingerprint you verified or tick the first-use session trust option."
        : detail;
    $("pageError").textContent = friendlyError;
    $("error").textContent = friendlyError;
    $("logs").textContent = "Connection failed: " + friendlyError;
  } finally {
    busy = false;
    renderProfiles();
    await poll();
  }
}
$("connection").onsubmit = (e) => {
  e.preventDefault();
  $("saveProfile").click();
};
async function stopConnection() {
  try {
    await api("stop", {});
    await poll();
  } catch (e) {
    $("pageError").textContent = e.message;
  }
}
$("summaryDisconnect").onclick = stopConnection;

$("closeEditor").onclick = requestCloseEditor;
$("cancelEditor").onclick = requestCloseEditor;
$("addRoute").onclick = () => {
  try {
    const value = $("routeValue").value.trim();
    if (!value || /[\r\n]/.test(value))
      throw new Error("Enter a single domain, IP range, or process name.");
    const line =
      $("routeAction").value + " " + $("routeKind").value + " " + value;
    const text = [$("routingRules").value.trim(), line]
      .filter(Boolean)
      .join("\n");
    TunnelNestProfileOptions.routeRules(text);
    $("routingRules").value = text;
    $("routeValue").value = "";
    $("error").textContent = "";
  } catch (e) {
    $("error").textContent = e.message;
  }
};
$("searchProfiles").oninput = renderProfiles;
document.querySelectorAll("[data-filter]").forEach(
  (b) =>
    (b.onclick = () => {
      profileFilter = b.dataset.filter;
      document
        .querySelectorAll("[data-filter]")
        .forEach((x) => {
          x.classList.toggle("selected", x === b);
          x.setAttribute?.("aria-pressed", String(x === b));
        });
      renderProfiles();
    }),
);
$("expandLog").onclick = () => {
  const expanded = $("liveActivity").classList.toggle("expanded");
  $("expandLog").textContent = expanded ? "Collapse" : "Expand";
  $("expandLog").setAttribute("aria-expanded", String(expanded));
};
