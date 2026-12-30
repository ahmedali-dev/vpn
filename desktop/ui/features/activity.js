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
      $("appVersion").hidden = false;
      $("appVersion").setAttribute(
        "aria-label",
        "Application version " + s.version,
      );
    }
    administrator = s.administrator;
    helperAvailable = !!s.helperAvailable;
    connectionState = s.state;
    lastLogFile = s.logFile || "";
    if (s.logError) $("pageError").textContent = s.logError;
    if ($("logsDialog").open && $("followSavedLogs").checked)
      refreshSavedLogs();
    const active = [
      "connected",
      "degraded",
      "connecting",
      "verifying",
      "reconnecting",
      "stopping",
    ].includes(s.state);
    $("badge").textContent =
      s.state === "connected" && s.connection?.server
        ? "Connected · " + s.connection.server
        : s.state[0].toUpperCase() + s.state.slice(1);
    $("badge").classList.toggle("active", s.state === "connected");
    $("indicator").classList.toggle("active", s.state === "connected");
    $("status").textContent = {
      degraded: "Needs Attention",
      connected: "Tunnel Active",
      connecting: "Connecting",
      verifying: "Verifying",
      reconnecting: "Reconnecting",
      stopping: "Disconnecting",
      error: "Connection Failed",
      disconnected: "Disconnected",
    }[s.state];
    $("statusHint").textContent =
      s.health?.state === "degraded"
        ? s.health.error
        : active
          ? s.connection
            ? "Active profile: " +
              s.connection.server +
              " · SNI " +
              s.connection.sni +
              ". Disconnect and reconnect to apply profile changes."
            : "Check the activity log for upstream connectivity."
          : savedProfiles.length
            ? "Select a profile, then connect. Full-device VPN is optional."
            : "Import a profile or configure SSH to begin.";
    $("summaryState").textContent = s.state === "disconnected" ? "READY" : s.state.toUpperCase();
    $("summaryDisconnect").hidden = !active;
    const selected = savedProfiles.find((p) => p.id === activeProfileId);
    if (selected) {
      const d = profileDetails(selected);
      $("summaryProxy").textContent =
        "127.0.0.1:" + (d.get("-socks-port") || "1082");
      $("summaryRoute").textContent = TunnelNestProfileOptions.normalize(
        selected.args,
      ).includes("-tun")
        ? "Full-device VPN"
        : "Proxy mode";
      $("summaryTLS").textContent = d.get("-tls-version") || "Automatic";
    }
    const cardState =
      connectionState +
      ":" +
      activeProfileId +
      ":" +
      s.health?.state +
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
      $("pageError").textContent = text;
    }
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
    $("badge").textContent = "Control service unavailable";
    $("error").textContent = e.message;
    $("quickConnect").disabled = true;
    $("quickPower").disabled = true;
  }
}

/* ---------- Phase 6/9: outcome recording + opt-in group failover ---------- */
let lastOutcomeState = "";
let failoverCooldownUntil = 0;
let failoverInFlight = false;
function trackConnectionOutcome(s) {
  const prev = lastOutcomeState;
  lastOutcomeState = s.state;
  if (!activeProfileId) return;
  if (s.state === "connected" && prev !== "connected" && prev !== "") {
    api("profiles/record-result", { id: activeProfileId, success: true }).catch(() => {});
  }
  if (s.state === "error" && prev !== "error") {
    api("profiles/record-result", { id: activeProfileId, success: false }).catch(() => {});
  }
  maybeFailover(s);
}
async function maybeFailover(s) {
  // Opt-in only. Advance within the active profile's group after repeated
  // retryable failures; NEVER hop on authentication/identity/configuration
  // permanent failures. TUN stays held fail-closed by the backend during
  // stop/start; cooldown prevents flapping.
  try {
    if (typeof uiPrefs === "undefined" || uiPrefs.failoverEnabled !== true) return;
    if (failoverInFlight || Date.now() < failoverCooldownUntil) return;
    if (!["reconnecting", "error"].includes(s.state)) return;
    const category = s.recovery?.lastFailure?.category || "";
    if (["authentication", "identity", "configuration"].includes(category)) return;
    const attempts = Number(s.recovery?.attempt || 0);
    if (s.state === "reconnecting" && attempts < 3) return;
    const active = savedProfiles.find((p) => p.id === activeProfileId);
    if (!active?.group) return;
    const members = savedProfiles
      .filter((p) => p.group === active.group && !p.locked && !p.needsCredentials)
      .sort((a, b) => String(a.name).localeCompare(String(b.name)));
    if (members.length < 2) return;
    const idx = members.findIndex((p) => p.id === active.id);
    const next = members[(idx + 1) % members.length];
    if (!next || next.id === active.id) return;
    failoverInFlight = true;
    failoverCooldownUntil = Date.now() + 120000;
    showOperationMessage(
      `Failover: “${active.name}” keeps failing — switching to “${next.name}” in group “${active.group}”.`,
      "error",
    );
    api("profiles/record-result", { id: active.id, success: false }).catch(() => {});
    await stopConnection();
    await runProfile(next);
  } catch {
    // Failover is best-effort; the backend slow-retry remains the backstop.
  } finally {
    failoverInFlight = false;
  }
}
