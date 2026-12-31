"use strict";

/**
 * Server status: on-demand reachability checks, connection timer and
 * copy-proxy. Checks never run by themselves and never delay connecting.
 */
const serverResults = new Map(); // profile id -> {state, ms, detail}
let serverCheckRunning = false;
let connectedSince = 0;

function serverStatusText(result) {
  if (!result) return "Not checked";
  if (result.state === "checking") return "Checking…";
  if (result.state === "online") return "Online · " + Math.round(result.ms) + " ms";
  if (result.state === "stored") return "Usually " + Math.round(result.ms) + " ms";
  if (result.state === "unknown") return "Not checked";
  return "Unreachable";
}

function formatUptime(milliseconds) {
  const total = Math.max(0, Math.floor(milliseconds / 1000));
  return [total / 3600, (total % 3600) / 60, total % 60]
    .map((part) => String(Math.floor(part)).padStart(2, "0"))
    .join(":");
}

/* The last measurement survives a restart: the backend stores it. */
function serverStatusChip(profile) {
  const stored = Number.isFinite(profile.lastLatencyMs) && profile.lastLatencyMs !== null
    ? { state: "stored", ms: profile.lastLatencyMs, detail: "Last measured " + (profile.lastCheckedAt || "earlier") }
    : { state: "unknown", detail: "Press Check servers to test it" };
  const result = serverResults.get(profile.id) || stored;
  const chip = document.createElement("span");
  chip.className = "serverChip";
  chip.dataset.state = result.state;
  chip.textContent = serverStatusText(result);
  chip.title = result.detail || "";
  return chip;
}

// With full-device VPN on, a probe would travel through the tunnel and mislead.
function serverChecksBlocked() {
  return busy || (isRunning() && lastStartedArgs.includes("-tun"));
}

function updateServerStatus(selected) {
  const button = $("checkServers");
  button.disabled = serverCheckRunning || serverChecksBlocked() || !savedProfiles.length;
  button.textContent = serverCheckRunning ? "Checking…" : "Check servers";
  button.title = isRunning() && lastStartedArgs.includes("-tun")
    ? "Disconnect full-device VPN to check servers"
    : "Test whether each saved server answers";

  const result = selected && serverResults.get(selected.id);
  const value = $("summaryServer");
  value.textContent = serverStatusText(result);
  value.dataset.state = result ? result.state : "unknown";
  value.title = result?.detail || "";

  const live = connectionState === "connected" || connectionState === "degraded";
  if (!live) connectedSince = 0;
  else if (!connectedSince) connectedSince = Date.now();
  updateUptime();
}

function updateUptime() {
  $("summaryUptime").textContent = connectedSince ? formatUptime(Date.now() - connectedSince) : "—";
}

async function checkServers() {
  if (serverCheckRunning || serverChecksBlocked()) return;
  serverCheckRunning = true;
  try {
    // One at a time: the backend runs a single diagnostic at once.
    for (const profile of [...savedProfiles]) {
      if (serverChecksBlocked()) break;
      serverResults.set(profile.id, { state: "checking" });
      renderProfiles();
      try {
        const probe = await api("profiles/latency", { id: profile.id });
        serverResults.set(profile.id, Number.isFinite(probe?.latencyMs)
          ? { state: "online", ms: probe.latencyMs, detail: probe.note || probe.method || "" }
          : { state: "offline", detail: probe?.error || "No answer" });
      } catch (error) {
        serverResults.set(profile.id, { state: "offline", detail: error.message });
      }
    }
  } finally {
    serverCheckRunning = false;
    for (const [id, result] of serverResults)
      if (result.state === "checking") serverResults.delete(id);
    renderProfiles();
  }
}

async function copyProxyAddress() {
  const address = $("summaryProxy").textContent;
  if (!address || address === "—") return;
  try {
    await navigator.clipboard.writeText(address);
    showOperationMessage("Proxy address copied", "success");
  } catch {
    showOperationMessage("Could not copy from this window.", "error");
  }
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = { serverStatusText, formatUptime };
} else {
  $("checkServers").onclick = checkServers;
  $("copyProxy").onclick = copyProxyAddress;
  if (typeof setInterval === "function") setInterval(updateUptime, 1000);
}
