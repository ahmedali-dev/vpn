"use strict";

/**
 * Status panel.
 * Turns the control service's status into one honest state, a sentence and at
 * most one next step, and shows live speed, delay and the exit address.
 * Green ("protected") requires proof that the tunnel carried data.
 */
const PANEL_TEXT = {
  disconnected: { title: "Not connected", tag: "OFF" },
  connecting: { title: "Connecting", tag: "CONNECTING", hint: "Contacting the server…" },
  checking: { title: "Checking the tunnel", tag: "CHECKING", hint: "The connection is up. Waiting for the first reply through the tunnel." },
  protected: { title: "Connected", tag: "VERIFIED" },
  degraded: { title: "Needs attention", tag: "UNSTABLE" },
  reconnecting: { title: "Reconnecting", tag: "RECONNECTING" },
  stopping: { title: "Disconnecting", tag: "DISCONNECTING", hint: "Closing the tunnel and restoring your network…" },
  failed: { title: "Connection failed", tag: "FAILED" },
  blocked: { title: "Traffic blocked", tag: "BLOCKED" },
};

/* What went wrong and the one thing to do about it, by backend error code. */
const FAILURE_ADVICE = {
  "E-SSH-AUTH": { text: "The server rejected your username, password or key.", fix: "Check the username, password or key in the profile.", action: "edit", label: "Edit sign-in details", field: "password", step: 2 },
  "E-HOSTKEY": { text: "The server's identity is not the one you trust. Do not continue unless you know why it changed.", fix: "Ask the server owner whether the key was changed.", action: "edit", label: "Review server key", field: "hostKey", step: 1 },
  "E-TLS-TRUST": { text: "The server's certificate could not be verified.", fix: "Check the SNI host and the certificate setting of this server.", action: "edit", label: "Review security settings", field: "sshSNI", step: 1 },
  "E-DNS": { text: "The server's address could not be found. Check the server name and your internet connection.", action: "retry", label: "Try again", step: 0 },
  "E-TRANSPORT": { text: "The server did not answer. It may be down, or this network may block it.", fix: "Check your internet connection, or try another server or network.", action: "retry", label: "Try again", step: 0 },
  "E-TUN": { text: "Full-device routing could not be set up.", fix: "Turn off other VPNs, then connect again.", action: "log", label: "Show log", step: 3 },
  "E-CORE": { text: "The networking core stopped.", fix: "Turn on Show details to see the core's messages.", action: "log", label: "Show log", step: 0 },
  "E-CONFIG": { text: "This profile has a setting that does not work.", fix: "Open the profile and correct the setting named in this line.", action: "edit", label: "Edit profile", field: "profileName", step: 0 },
};
// The server answered, but not with TLS.
const NOT_TLS = { text: "This server port does not use TLS.", fix: "Turn TLS off in the profile, or check the port number.", action: "edit", label: "Edit profile", field: "profileName", step: 1 };
function failureAdvice(code, reason) {
  if (/wrong version number|tls_validate_record_header/i.test(reason || "")) return NOT_TLS;
  return FAILURE_ADVICE[code] || null;
}
/* Found by testing the internet and the server separately, outside the tunnel. */
const OUTAGE_TEXT = {
  internet: { title: "No internet", text: "Your internet connection is not working, so the VPN cannot reach the server. Check your Wi-Fi or mobile data." },
  server: { title: "Server not answering", text: "Your internet works, but the VPN server is not answering. You can wait or try another server." },
  tunnel: { title: "No data through the VPN", text: "Your internet works and the VPN server answers, but no data gets through the tunnel." },
};
function outageOf(status) {
  return OUTAGE_TEXT[status?.outage?.cause] || null;
}
const REMEMBERED_KEY_CHANGED = /different key than the one remembered/i;

function panelState(status, running = connectionState) {
  const health = status?.health?.state;
  if (status?.recovery?.trafficBlocked) return "blocked";
  switch (running) {
    case "connected":
      return health === "healthy" ? "protected" : health === "degraded" ? "degraded" : "checking";
    case "degraded": return "degraded";
    case "connecting":
    case "verifying": return "connecting";
    case "reconnecting":
    case "stopping": return running;
    case "error": return "failed";
    default: return "disconnected";
  }
}

function failureOf(status) {
  const last = status?.recovery?.lastFailure;
  const code = status?.errorCode || last?.errorCode || "";
  const reason = status?.error || last?.reason || "";
  return { code, reason, advice: failureAdvice(code, reason) };
}

function secondsUntil(stamp, now = Date.now()) {
  const at = Date.parse(stamp || "");
  return Number.isFinite(at) ? Math.max(0, Math.ceil((at - now) / 1000)) : null;
}

/* The current reconnect attempt and the wait before it. */
function retryProgress(status, now) {
  const recovery = status?.recovery || {};
  const wait = secondsUntil(recovery.nextRetryAt, now);
  const limit = Number(recovery.maxAttempts || 0);
  const number = limit
    ? Math.min(Math.max(Number(recovery.attemptsUsed ?? recovery.consecutiveFailures) || 0, 1), limit)
    : Number(recovery.attempt || 0) + (wait ? 1 : 0);
  const total = Date.parse(recovery.nextRetryAt || "") - Date.parse(recovery.waitStartedAt || "");
  return {
    count: limit ? `Attempt ${number} of ${limit}` : number ? `Attempt ${number}` : "Reconnecting",
    wait: wait ? `Next try in ${formatWait(wait)}` : "Trying now…",
    waiting: !!wait,
    progress: wait && total > 0
      ? Math.min(1, Math.max(0, 1 - (Date.parse(recovery.nextRetryAt) - now) / total)) : null,
  };
}
function formatWait(seconds) {
  return seconds < 60 ? `${seconds}s` : `${Math.floor(seconds / 60)}m ${seconds % 60}s`;
}
/* Whether anything still protects this device after the tunnel ended. */
function trafficAfterStop(status) {
  if (!status) return "";
  if (!status?.tunActive) return "Apps that use the local proxy have no connection now.";
  return status.recovery?.tunCleanupVerified === false
    ? "TunnelNest could not confirm that its routes were removed, so your internet may not work until you restart the app."
    : "The VPN is off: this device now uses its normal connection, unprotected.";
}

/* {state, title, tag, hint, action: {kind, label, field?} | null} */
function describePanel(status, running, hasProfiles, now = Date.now()) {
  const state = panelState(status, running);
  const copy = { state, ...PANEL_TEXT[state], hint: PANEL_TEXT[state].hint || "", action: null };
  const failure = failureOf(status);
  if (state === "disconnected")
    copy.hint = hasProfiles ? "Your traffic uses your normal connection." : "Add a connection to get started.";
  else if (state === "protected")
    copy.hint = status?.tunActive
      ? "All traffic from this device goes through the tunnel."
      : "Apps that use the local proxy go through the tunnel.";
  else if (state === "blocked") {
    const limit = Number(status.recovery.maxAttempts) || 0;
    copy.hint = `${limit ? `${limit} attempt${limit === 1 ? "" : "s"} failed. ` : ""}Nothing leaves this device until you try again or disconnect.`;
    copy.action = { kind: "nudge", label: "Try again" };
  } else if (state === "degraded") {
    // The technical reason stays available as a tooltip and in the log.
    const outage = outageOf(status);
    if (outage) copy.title = outage.title;
    copy.hint = `${outage?.text || "The tunnel is not answering properly."} TunnelNest keeps checking and reconnects if this continues.`;
    copy.detail = status?.health?.error || "";
    copy.action = { kind: "check", label: "Check now" };
  } else if (state === "reconnecting") {
    copy.retry = retryProgress(status, now);
    const parts = [outageOf(status)?.text || failure.advice?.text || "The connection was interrupted."];
    if (copy.retry.waiting) copy.action = { kind: "nudge", label: "Retry now" };
    if (status?.recovery?.tunHeldFailClosed && status?.tunActive)
      parts.push("Traffic is blocked until it reconnects.");
    copy.hint = parts.join(" ");
  } else if (state === "failed") {
    if (REMEMBERED_KEY_CHANGED.test(failure.reason)) {
      copy.hint = "This server now has a different key than before. If it was not reinstalled, someone may be intercepting the connection.";
      copy.action = { kind: "forget-key", label: "The server was reinstalled…" };
    } else {
      const advice = failure.advice;
      copy.hint = outageOf(status)?.text || advice?.text || failure.reason || "The connection stopped.";
      copy.action = advice
        ? { kind: advice.action, label: advice.label, field: advice.field }
        : { kind: "retry", label: "Try again" };
    }
    if (status?.recovery?.gaveUp) {
      const limit = Number(status.recovery.maxAttempts);
      copy.title = "Stopped reconnecting";
      copy.tag = "STOPPED";
      copy.hint = `${limit} attempt${limit === 1 ? "" : "s"} failed. ${copy.hint}`;
      copy.action = { kind: "retry", label: "Try again" };
    }
    copy.hint = `${copy.hint} ${trafficAfterStop(status)}`.trim();
  }
  const serving = status?.connection;
  if (serving?.backup && ["protected", "checking", "degraded", "reconnecting"].includes(state))
    copy.hint = `Using the backup server “${serving.profileName}”, because your server did not answer. ${copy.hint}`;
  return copy;
}

/* Connection steps: the backend reports the last finished stage. */
const STAGE_STEP = [
  [/DNS preparation|TCP connection/i, 0],
  [/TLS|key exchange/i, 1],
  [/authentication/i, 2],
  [/TUN|routing/i, 3],
];
function connectionSteps(status, state, mode, fullDevice) {
  const names = mode === "ssh" ? ["Server", "Secure link", "Sign in"] : ["Server", "Core"];
  if (fullDevice) names.push("Routing");
  names.push("Verified");
  const last = names.length - 1;
  let current = 0, failed = -1;
  if (state === "protected") current = names.length;
  else if (state === "checking" || state === "degraded") current = last;
  else if (state === "failed") {
    const step = failureOf(status).advice?.step ?? 0;
    failed = current = step === 3 ? names.indexOf("Routing") : Math.min(step, mode === "ssh" ? 2 : 1);
    if (failed < 0) failed = current = last;
  } else {
    const stage = status?.recovery?.lastStage;
    if (mode === "ssh") {
      const match = STAGE_STEP.find(([pattern]) => pattern.test(stage?.name || ""));
      if (match) current = Math.min(match[1] + (stage.success === true ? 1 : 0), last);
    } else if (/Core startup/i.test(stage?.name || "")) current = Math.min(2, last);
    else if (stage?.name) current = 1;
  }
  return names.map((name, i) => ({
    name,
    state: i === failed ? "failed" : i < current ? "done" : i === current ? "active" : "todo",
  }));
}

/* Live speed from real byte counters. Null when the core provides none. */
const SPEED_SAMPLES = 60;
let speedSamples = [];
let speedLast = null;
function sampleSpeed(status, state, now = Date.now()) {
  const quality = status?.quality;
  if (!["protected", "checking", "degraded"].includes(state) || !quality?.bytesAvailable) {
    speedSamples = [];
    speedLast = null;
    return null;
  }
  const up = Number(quality.bytesUp) || 0, down = Number(quality.bytesDown) || 0;
  // The panel redraws more often than the status is fetched.
  if (speedLast && speedLast.status === status) return speedSamples.at(-1) || null;
  if (speedLast && up >= speedLast.up && down >= speedLast.down) {
    const seconds = (now - speedLast.at) / 1000;
    speedSamples.push({ down: (down - speedLast.down) / seconds, up: (up - speedLast.up) / seconds });
    speedSamples = speedSamples.slice(-SPEED_SAMPLES);
  }
  speedLast = { at: now, up, down, status };
  return speedSamples.at(-1) || null;
}
function formatSpeed(bytesPerSecond) {
  if (!Number.isFinite(bytesPerSecond)) return "—";
  const bits = bytesPerSecond * 8;
  if (bits < 1000) return "0 kbit/s";
  if (bits < 1e6) return `${Math.round(bits / 1000)} kbit/s`;
  return `${(bits / 1e6).toFixed(bits < 1e7 ? 1 : 0)} Mbit/s`;
}
function formatAgo(stamp, now = Date.now()) {
  const at = Date.parse(stamp || "");
  if (!Number.isFinite(at)) return "Not yet";
  const seconds = Math.max(0, Math.round((now - at) / 1000));
  if (seconds < 5) return "Just now";
  if (seconds < 60) return `${seconds}s ago`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min ago`;
  return `${Math.floor(seconds / 3600)} h ago`;
}
/* The highest value on the graph: a round number, at least 1 Mbit/s. */
function graphTop(samples) {
  const most = Math.max(0, ...samples.flatMap((s) => [s.down, s.up])) * 8;
  let top = 1e6;
  for (let step = 0; top < most; step++) top *= step % 3 === 1 ? 2.5 : 2;
  return top / 8;
}
/* SVG path of one speed; the newest sample is at the right edge. */
function speedPath(samples, key, width, height, top) {
  if (samples.length < 2) return "";
  const step = width / (SPEED_SAMPLES - 1);
  const start = width - (samples.length - 1) * step;
  return samples
    .map((s, i) => `${i ? "L" : "M"}${(start + i * step).toFixed(1)} ${(height - 1 - (s[key] / top) * (height - 2)).toFixed(1)}`)
    .join("");
}
function renderGraph(speed) {
  const width = 600, height = 150, top = graphTop(speedSamples);
  const draw = (id, path) => document.getElementById(id)?.setAttribute("d", path);
  const down = speedPath(speedSamples, "down", width, height, top);
  const from = width - (speedSamples.length - 1) * (width / (SPEED_SAMPLES - 1));
  draw("speedLine", down);
  draw("uploadLine", speedPath(speedSamples, "up", width, height, top));
  draw("speedArea", down ? `${down}L${width} ${height}L${from.toFixed(1)} ${height}Z` : "");
  setText("liveDown", speed ? formatSpeed(speed.down) : null);
  setText("liveUp", speed ? formatSpeed(speed.up) : null);
  setText("graphTop", down ? formatSpeed(top) : null);
}

let panelAction = null;
function renderTunnelPanel(selected, fullDevice) {
  const panel = document.getElementById("connectionSummary");
  if (!panel) return;
  const usable = savedProfiles.filter((p) => !p.locked);
  const status = connectionState === "disconnected" ? null : latestStatus;
  const copy = describePanel(status, connectionState, usable.length > 0);
  document.body.dataset.panelState = copy.state;
  setText("status", copy.title);
  setText("statusHint", copy.hint);
  document.getElementById("statusHint")?.setAttribute("title", copy.detail || "");
  const pill = document.getElementById("badge");
  if (pill) pill.dataset.state = copy.state;
  setText("badge", copy.title);
  const button = document.getElementById("panelAction");
  if (button) {
    panelAction = copy.action;
    button.hidden = !copy.action;
    if (copy.action) setText("panelAction", copy.action.label);
  }
  const retry = document.getElementById("retryStatus");
  if (retry) {
    retry.hidden = !copy.retry;
    if (copy.retry) {
      setText("retryCount", copy.retry.count);
      setText("retryWait", copy.retry.wait);
      const bar = document.getElementById("retryProgress");
      if (copy.retry.progress === null) bar?.removeAttribute?.("value");
      else if (bar) bar.value = copy.retry.progress;
    }
  }
  renderGraph(sampleSpeed(status, copy.state));
  const steps = document.getElementById("connectSteps");
  if (steps) steps.hidden = !["connecting", "checking", "failed"].includes(copy.state);
  if (steps && !steps.hidden) {
    const list = connectionSteps(status, copy.state, selected?.mode || "ssh", fullDevice);
    const key = JSON.stringify(list);
    if (steps.dataset.key !== key) {
      steps.dataset.key = key;
      steps.replaceChildren(...list.map((step) => {
        const item = document.createElement("li");
        item.dataset.state = step.state;
        const mark = document.createElement("span");
        mark.className = "stepMark";
        mark.setAttribute("aria-hidden", "true");
        mark.textContent = { done: "✓", failed: "✕", active: "●", todo: "" }[step.state];
        const word = document.createElement("span");
        word.className = "srOnly";
        word.textContent = { done: " done", failed: " failed", active: " in progress", todo: " waiting" }[step.state];
        item.append(mark, step.name, word);
        return item;
      }));
    }
  }
}

async function runPanelAction() {
  const action = panelAction;
  const profile = savedProfiles.find((p) => p.id === (activeProfileId || selectedProfileId));
  if (!action) return;
  if (action.kind === "nudge" || action.kind === "check") {
    await api("nudge", {}).catch((error) => showOperationMessage(error.message, "error"));
    await poll();
  } else if (action.kind === "retry") {
    if (isRunning()) await stopConnection();
    if (profile) await runProfile(profile);
  } else if (action.kind === "log") showConnectionLog(true);
  else if (action.kind === "edit" && profile) editProfile(profile, action.field);
  else if (action.kind === "forget-key") {
    const connection = latestStatus?.connection || {};
    if (!connection.sshHost || !(await askUser({
      title: "Forget the old server key?",
      text: "Only continue if you know this server was reinstalled or replaced. The next key it shows will be trusted.",
      yes: "Forget the key", danger: true,
    }))) return;
    await api("trust/forget", { host: connection.sshHost, port: Number(connection.sshPort) });
    if (isRunning()) await stopConnection();
    if (profile) await runProfile(profile);
  }
}
if (typeof module !== "undefined" && module.exports) {
  module.exports = { panelState, describePanel, failureAdvice, connectionSteps, sampleSpeed, formatSpeed, formatAgo, speedPath, graphTop };
} else {
  const button = document.getElementById("panelAction");
  if (button) button.onclick = runPanelAction;
  // The tray menu runs the same code as the buttons in the window.
  globalThis.TunnelTray = {
    toggle: () => quickConnect(),
    connect: (id) => {
      const profile = savedProfiles.find((p) => p.id === id);
      if (profile) switchProfile(profile);
    },
  };
  if (typeof setInterval === "function")
    setInterval(() => {
      if (["reconnecting", "connected"].includes(connectionState)) updateDashboard();
    }, 1000);
}
