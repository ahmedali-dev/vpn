"use strict";

/**
 * Live connection activity controller.
 * Polls status, renders health/recovery state and appends the running connection activity log.
 */
async function poll() {
  try {
    const s = await api("status");
    latestStatus = s;
    if (typeof s.version === "string" && s.version) {
      $("appVersion").textContent = "v" + s.version;
    }
    administrator = s.administrator;
    helperAvailable = !!s.helperAvailable;
    connectionState = s.state;
    lastLogFile = s.logFile || "";
    let problem = s.logError || "";
    if ($("logsDialog").open && $("followSavedLogs").checked)
      refreshSavedLogs();
    // After a restart of the window the engine still knows the chosen server.
    if (isRunning() && !activeProfileId) activeProfileId = s.connection?.chosenId || 0;
    const cardState =
      connectionState +
      ":" +
      activeProfileId +
      ":" +
      s.health?.state +
      ":" +
      (s.connection?.profileId || "") +
      ":" +
      JSON.stringify([
        s.recovery?.lastFailure || null,
        s.transportErrors?.recentUpstreamFailures > 0
          ? s.transportErrors?.lastReason
          : null,
      ]);
    if (cardState !== lastCardState) {
      lastCardState = cardState;
      renderProfiles();
    }
    $("admin").textContent = s.administrator
      ? "Administrator privileges available for full-device VPN."
      : "Full-device VPN will request system administrator authorization when you connect.";
    if (s.error) {
      const code = s.errorCode || s.recovery?.lastFailure?.errorCode;
      const text = code ? s.error + " [" + code + "]" : s.error;
      $("error").textContent = text;
      // The state card explains known failures and offers the fix; the raw
      // text stays in the log.
      if (!code) problem ||= text;
    }
    showProblem(problem);
    if (s.logs !== lastLogs) {
      if (s.logs.length < lastLogs.length) clearOffset = 0;
      lastLogs = s.logs;
      if (typeof renderLogs === "function") renderLogs();
      else
        $("logs").textContent =
          s.logs.slice(clearOffset) || "Waiting for core output…";
      if ($("followLogs").checked) $("logs").scrollTop = $("logs").scrollHeight;
    }
    updateDashboard();
    trackConnectionOutcome(s);
  } catch (e) {
    $("badge").textContent = "No contact with the engine";
    $("badge").dataset.state = "failed";
    $("error").textContent = e.message;
    $("quickConnect").disabled = true;
  }
}

/* Each server keeps its own record of good and bad connections. */
let lastOutcomeState = "";
function trackConnectionOutcome(s) {
  const before = lastOutcomeState;
  lastOutcomeState = s.state;
  const id = s.connection?.profileId || activeProfileId;
  if (!id || s.state === before || !before) return;
  if (["connected", "error"].includes(s.state))
    api("profiles/record-result", { id, success: s.state === "connected" }).catch(() => {});
}
