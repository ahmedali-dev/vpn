"use strict";

/**
 * Test servers: signs in to each saved server for a moment and shows whether
 * the login works, the delay and, if wanted, the speed. Runs only on request.
 */
const serverChecks = new Map(); // profile id -> last result
let checkingServer = 0;
let checkProgress = null; // {done, total} while testing
let checkCancelled = false;

/* {text, state: "good" | "bad" | "busy" | "none"} */
function describeCheck(check) {
  if (!check) return { state: "none", text: "Not tested" };
  if (check.login === "rejected") return { state: "bad", text: "Login refused" };
  const delay = formatLatency(check.delayMs);
  if (!delay) return { state: "bad", text: check.login === "accepted" ? "No data" : "No answer" };
  const speed = Number(check.downloadMbps) > 0 ? ` · ${Number(check.downloadMbps).toFixed(Number(check.downloadMbps) < 10 ? 1 : 0)} Mbit/s` : "";
  return { state: "good", text: delay + speed };
}
function serverCheckChip(profile) {
  const check = serverChecks.get(profile.id);
  const usual = formatLatency(profile.lastLatencyMs);
  const shown = checkingServer === profile.id ? { state: "busy", text: "Testing…" }
    : !check && usual ? { state: "usual", text: "Usually " + usual } : describeCheck(check);
  const chip = document.createElement("span");
  chip.className = "serverChip";
  chip.dataset.state = shown.state;
  chip.textContent = shown.text;
  chip.title = check
    ? [check.error, check.checkedAt && "Tested " + formatAgo(check.checkedAt).toLowerCase()].filter(Boolean).join(" · ")
    : "Press Test servers";
  return chip;
}
// With full-device VPN on, the test would go through the connected server.
function serverChecksBlocked() {
  return busy || (isRunning() && !!latestStatus?.tunActive);
}
function renderServerCheck() {
  const button = document.getElementById("checkServers");
  if (!button) return;
  const blocked = serverChecksBlocked();
  button.disabled = !checkProgress && (blocked || !savedProfiles.length);
  button.textContent = checkProgress
    ? `Stop (${checkProgress.done} of ${checkProgress.total})` : "Test servers";
  button.title = blocked && !checkProgress
    ? "Disconnect full-device VPN first"
    : "Signs in to every saved server and measures the delay";
  $("checkSpeed").disabled = !!checkProgress;
}
async function loadServerChecks() {
  try {
    const saved = await api("profiles/checks");
    serverChecks.clear();
    for (const [id, check] of Object.entries(saved || {})) serverChecks.set(Number(id), check);
  } catch { /* results are a help, not a need */ }
}
async function checkServers() {
  if (checkProgress) { checkCancelled = true; return; }
  if (serverChecksBlocked()) return;
  const list = savedProfiles.filter((p) => !p.locked && !p.needsCredentials);
  const speed = $("checkSpeed").checked;
  checkCancelled = false;
  checkProgress = { done: 0, total: list.length };
  try {
    // One after the other: together they would slow each other down.
    for (const profile of list) {
      if (checkCancelled || serverChecksBlocked()) break;
      checkingServer = profile.id;
      renderProfiles();
      try {
        serverChecks.set(profile.id, await api("profiles/check", { id: profile.id, speed }));
      } catch (error) {
        serverChecks.set(profile.id, { login: "unknown", error: error.message });
      }
      checkProgress.done++;
    }
    const works = list.filter((p) => describeCheck(serverChecks.get(p.id)).state === "good").length;
    showOperationMessage(checkCancelled ? "Test stopped." : `${works} of ${list.length} servers work.`, "info");
  } finally {
    checkingServer = 0;
    checkProgress = null;
    renderProfiles();
  }
}
if (typeof module !== "undefined" && module.exports) {
  module.exports = { describeCheck };
} else if (document.getElementById("checkServers")) {
  $("checkServers").onclick = checkServers;
}
