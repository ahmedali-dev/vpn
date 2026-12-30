"use strict";

let connectionLogDismissed = true; // opens only on request
let connectionLogCompact = true; // docked; Expand enlarges it
let focusLogOnOpen = false;

/**
 * Connection dashboard presenter.
 * Displays selected profile details, routing choice, transport failures and live power-button state.
 */

/**
 * Console design chrome: live prompt line, honest state progression
 * (connecting -> verifying -> connected, straight from connectionState;
 * the status payload only exposes the last completed stage, so no fake
 * DNS/TLS/auth stages are shown), tmux-style status bar, log level
 * filtering and keyboard shortcuts. Everything is driven by real app
 * state and guarded so test fixtures without these elements still load.
 */
function consoleSlug(name) {
  const slug = String(name || "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
  return slug || "profile";
}
function consolePromptText(selected, tun) {
  if (!selected) return "tunnelnest profile add";
  const slug = consoleSlug(selected.name);
  switch (connectionState) {
    case "connected":
    case "degraded":
      return "tunnelnest status --watch";
    case "connecting":
    case "verifying":
    case "reconnecting":
      return "tunnelnest connect " + slug + " …";
    case "stopping":
      return "tunnelnest disconnect";
    case "error":
      return "tunnelnest connect " + slug + " (retry)";
    default:
      return "tunnelnest connect " + slug + (tun ? " --tun" : "");
  }
}
function updateConsoleChrome(selected, tun) {
  const prompt = document.getElementById("consolePromptText");
  if (prompt) prompt.textContent = consolePromptText(selected, tun);
  const stageState = {
    disconnected: ["todo", "todo", "todo"],
    connecting: ["active", "todo", "todo"],
    reconnecting: ["active", "todo", "todo"],
    verifying: ["done", "active", "todo"],
    connected: ["done", "done", "done"],
    degraded: ["done", "done", "active"],
    stopping: ["todo", "todo", "todo"],
    error: ["active", "todo", "todo"],
  }[connectionState] || ["todo", "todo", "todo"];
  ["stageConnect", "stageVerify", "stageConnected"].forEach((id, i) => {
    const el = document.getElementById(id);
    if (!el) return;
    el.dataset.state = stageState[i];
    // Not colour-only: check / current / pending marks + sr text.
    const mark = el.querySelector?.(".stageMark");
    if (mark) mark.textContent = { done: "✓", active: "●", todo: "○" }[stageState[i]];
    const sr = el.querySelector?.(".stageStateText");
    if (sr) sr.textContent = { done: " (complete)", active: " (in progress)", todo: " (not started)" }[stageState[i]];
    if (stageState[i] === "active") el.setAttribute?.("aria-current", "step");
    else el.removeAttribute?.("aria-current");
  });
  // Polite live region announces state changes only (status bar itself
  // is aria-live=off so its clock/profile segments never spam).
  const live = document.getElementById("connectionLive");
  if (live && live.dataset.state !== connectionState) {
    live.dataset.state = connectionState;
    live.textContent = "Connection " + connectionState + ".";
  }
  const bar = document.getElementById("consoleStatusBar");
  if (!bar) return;
  bar.dataset.state = connectionState;
  const set = (id, text) => {
    const el = document.getElementById(id);
    if (el) el.textContent = text;
  };
  set("sbState", {
    disconnected: "READY", connecting: "CONNECTING", verifying: "VERIFYING",
    reconnecting: "RECONNECTING", connected: "CONNECTED", degraded: "DEGRADED",
    stopping: "STOPPING", error: "ERROR",
  }[connectionState] || connectionState.toUpperCase());
  set("sbProfile", selected?.name || "—");
  set("sbProxy", document.getElementById("summaryProxy")?.textContent || "127.0.0.1:1082");
  set("sbTun", tun ? "on" : "off");
  set("sbVersion", document.getElementById("appVersion")?.textContent || "");
}
if (typeof setInterval === "function") {
  setInterval(() => {
    const clock = document.getElementById("sbClock");
    if (clock) clock.textContent = new Date().toTimeString().slice(0, 8);
  }, 1000);
}

/* Log level filter: real lines are "timestamp [LEVEL] [COMPONENT] msg". */
let logLevelFilter = "ALL";
function filteredLogText() {
  const text = lastLogs.slice(clearOffset);
  const query = (document.getElementById("logSearch")?.value || "").trim().toLowerCase();
  if (logLevelFilter === "ALL" && !query) return text;
  const tag = logLevelFilter === "ALL" ? "" : "[" + logLevelFilter + "]";
  return text
    .split("\n")
    .filter((line) => line.includes(tag) && line.toLowerCase().includes(query))
    .join("\n");
}
function parseLogLine(line) {
  const m = String(line).match(/^(\S+)\s+\[(INFO|WARN|ERROR|DEBUG)\]\s*(.*)$/);
  if (!m) return { time: "", level: "", component: "", text: String(line) };
  let time = m[1];
  if (time.includes("T")) {
    const date = new Date(time);
    time = Number.isNaN(date.getTime())
      ? time.slice(11, 19)
      : date.toTimeString().slice(0, 8);
  }
  let text = m[3], component = "";
  // "[COMPONENT] [session=… attempt=… code=…] message"
  const tagged = text.match(/^\[([A-Z0-9_-]+)\]\s*(?:\[session=[0-9a-f]+([^\]]*)\]\s*)?(.*)$/);
  if (tagged) {
    component = tagged[1];
    const attempt = tagged[2]?.match(/attempt=(\d+)/)?.[1];
    text = (Number(attempt) > 1 ? "(try " + attempt + ") " : "") + tagged[3];
  }
  return { time, level: m[2], component, text };
}
function renderLogs() {
  const box = document.getElementById("logs");
  if (!box) return;
  const text = filteredLogText();
  const fallback = text
    ? text
    : lastLogs.slice(clearOffset)
      ? "No matching lines in the current log."
      : "Waiting for core output…";
  // Warp-style blocks: one card per line (time / level / text / copy).
  // Guarded so stub-DOM tests keep the plain-text behaviour.
  if (!text || typeof document.createElement !== "function" || typeof document.createDocumentFragment !== "function" || !box.replaceChildren) {
    box.textContent = fallback;
    return;
  }
  const fragment = document.createDocumentFragment
    ? document.createDocumentFragment() : null;
  const host = fragment || box;
  if (!fragment) box.replaceChildren();
  for (const line of text.split("\n")) {
    if (!line.trim()) continue;
    const parsed = parseLogLine(line);
    const block = document.createElement("div");
    block.className = "logBlock";
    block.dataset.level = parsed.level;
    const time = document.createElement("span");
    time.className = "logTime"; time.textContent = parsed.time;
    const level = document.createElement("span");
    level.className = "logLevel"; level.textContent = parsed.level || "LOG";
    const body = document.createElement("span");
    body.className = "logText"; body.textContent = parsed.text;
    if (parsed.component) {
      const tag = document.createElement("span");
      tag.className = "logComponent"; tag.textContent = parsed.component;
      body.prepend?.(tag);
    }
    const copy = document.createElement("button");
    copy.type = "button"; copy.className = "logCopy"; copy.textContent = "⧉";
    copy.title = "Copy this log line";
    copy.setAttribute("aria-label", "Copy this log line");
    copy.onclick = async () => {
      try {
        await navigator.clipboard.writeText(line);
        if (typeof showOperationMessage === "function")
          showOperationMessage("Log line copied", "success");
      } catch {
        if (typeof showOperationMessage === "function")
          showOperationMessage("Could not copy from this window.", "error");
      }
    };
    block.append(time, level, body, copy);
    host.append(block);
  }
  if (fragment) box.replaceChildren(fragment);
}
document.querySelectorAll("[data-log-level]").forEach((chip) => {
  chip.onclick = () => {
    logLevelFilter = chip.dataset.logLevel || "ALL";
    document.querySelectorAll("[data-log-level]").forEach((other) => {
      const active = other === chip;
      other.classList.toggle("selected", active);
      other.setAttribute("aria-pressed", String(active));
    });
    renderLogs();
    const box = document.getElementById("logs");
    if (box && document.getElementById("followLogs")?.checked)
      box.scrollTop = box.scrollHeight;
  };
});
document.getElementById("logSearch")?.addEventListener?.("input", renderLogs);
{
  const copy = document.getElementById("copyLog");
  if (copy) copy.onclick = async () => {
    const text = filteredLogText();
    const lines = text ? text.split("\n").filter(Boolean).length : 0;
    try {
      await navigator.clipboard.writeText(text);
      if (typeof showOperationMessage === "function")
        showOperationMessage("$ Log copied (" + lines + " lines)", "success");
    } catch {
      if (typeof showOperationMessage === "function")
        showOperationMessage("Could not copy the log from this window.", "error");
    }
  };
}

/* Shortcuts: C connect/disconnect, / search, T theme. Pure decision
   function so the guard is unit-testable; never fires while typing,
   with modifiers, or while a modal dialog is open. */
function consoleShortcutAction(key, { typing = false, modalOpen = false, modified = false, enabled = true } = {}) {
  if (!enabled || typing || modalOpen || modified) return null;
  if (key === "/") return "search";
  if (key === "c" || key === "C") return "connect";
  if (key === "t" || key === "T") return "theme";
  if (key === "?") return "help";
  return null;
}
document.addEventListener("keydown", (event) => {
  const target = event.target;
  const typing = !!target?.closest?.("input, textarea, select, [contenteditable]");
  const action = consoleShortcutAction(event.key, {
    typing,
    modalOpen: !!document.querySelector("dialog[open]"),
    modified: event.metaKey || event.ctrlKey || event.altKey,
    enabled: typeof uiPrefs === "undefined" || uiPrefs.shortcutsEnabled !== false,
  });
  if (!action) return;
  event.preventDefault();
  if (action === "search") {
    const search = document.getElementById("searchProfiles");
    search?.focus();
    search?.select?.();
  } else if (action === "theme") {
    document.getElementById("themeToggle")?.click();
  } else if (action === "help") {
    document.getElementById("settingsNav")?.click();
  } else if (typeof quickConnect === "function") {
    quickConnect();
  }
});

function updateDashboard() {
  refreshTrust();
  $("indicator").classList.toggle(
    "connecting",
    busy ||
      ["connecting", "verifying", "reconnecting"].includes(connectionState),
  );
  const running = isRunning(),
    selected = savedProfiles.find(
      (p) => p.id === (running ? activeProfileId : selectedProfileId),
    );
  $("libraryCount").textContent = String(savedProfiles.length).padStart(2, "0");
  // Keep its space when idle so the header does not shift on connect.
  $("badge").classList.toggle("isUnused", connectionState === "disconnected");
  $("summaryState").textContent = connectionState === "disconnected" ? "READY" : connectionState.toUpperCase();
  $("selectedProfileName").textContent =
    selected?.name ||
    (running ? latestStatus?.connection?.server : "No profile selected") ||
    "Active connection";
  $("selectedProfileProtocol").textContent = selected
    ? selected.mode === "ssh"
      ? "SSH over TLS"
      : "Xray / V2Ray"
    : "Select or create a connection profile";
  const values = running ? lastStartedArgs : selected?.args || [],
    normalized = TunnelNestProfileOptions.normalize(values);
  const flag = (name) => {
    const index = normalized.indexOf(name);
    return index >= 0 ? normalized[index + 1] : "";
  };
  const tun = running
    ? normalized.includes("-tun")
    : (quickRoutingOverride ?? normalized.includes("-tun"));
  $("quickTun").checked = tun;
  $("quickTun").disabled = running || busy || !selected;
  $("quickRoutingHint").textContent = running
    ? "Disconnect before changing routing"
    : quickRoutingOverride === null
      ? "Applies when you connect"
      : "Override for the next connection only";
  $("summaryRoute").textContent = tun ? "Full-device VPN" : "Proxy mode";
  $("summaryProxy").textContent =
    "127.0.0.1:" + (flag("-socks-port") || "1082");
  $("summaryTLS").textContent =
    { auto: "Automatic", "tls1.2": "TLS 1.2 only", "tls1.3": "TLS 1.3 only" }[
      flag("-tls-version") || "auto"
    ] || flag("-tls-version");
  $("quickConnectText").textContent = running
    ? "Disconnect"
    : connectionState === "error" && selected
      ? "Retry connection"
      : selected
        ? "Connect to " + selected.name
        : "Add your first profile";
  // v8.2: one state hook for colour semantics (status word, state tag,
  // primary button) so error/connecting/connected never share a colour.
  document.body.dataset.connectionState = connectionState;
  $("summaryState").dataset.state = connectionState;
  const tunChip = document.getElementById("quickTunState");
  if (tunChip) {
    tunChip.textContent = tun ? "ON" : "OFF";
    tunChip.dataset.on = String(!!tun);
  }
  $("quickConnect").setAttribute("aria-busy", String(!!busy));
  $("quickPower").setAttribute(
    "aria-label",
    running ? "Disconnect" : "Connect selected profile",
  );
  $("quickConnect").disabled = $("quickPower").disabled =
    busy || connectionState === "stopping" || (running && !latestStatus);
  const recentStreamFailures =
    latestStatus?.transportErrors?.recentUpstreamFailures || 0;
  $("healthState").textContent = !running
    ? "Awaiting connection"
    : connectionState === "connected" &&
        latestStatus?.health?.state === "healthy"
      ? recentStreamFailures
        ? "Online · " +
          (recentStreamFailures >= 32 ? "32+" : recentStreamFailures) +
          " recent stream failures"
        : "Connection verified"
      : latestStatus?.health?.state === "degraded"
        ? "Needs attention"
        : "Connecting…";
  if (running && !lastStartedArgs.length) {
    $("summaryRoute").textContent = "See activity log";
    $("summaryProxy").textContent = "—";
    $("summaryTLS").textContent = "—";
    $("quickRoutingHint").textContent = "Routing managed by the active session";
  }
  $("healthState").classList.toggle(
    "healthy",
    !recentStreamFailures &&
      latestStatus?.health?.state === "healthy" &&
      connectionState === "connected",
  );
  updateConsoleChrome(selected, tun);
  if (typeof updateServerStatus === "function") updateServerStatus(selected);
  document.body.classList.toggle(
    "isConnected",
    connectionState === "connected",
  );
  const logDialog = $("connectionLogDialog");
  const connected = ["connected", "degraded"].includes(connectionState);
  const showConnectionLog = ["connecting", "verifying", "reconnecting", "connected", "degraded", "error"].includes(connectionState);
  const modalOpen = typeof modalDialogOpen === "function" && modalDialogOpen();
  const shouldShowLog = showConnectionLog && !connectionLogDismissed && !modalOpen;
  // A modal dialog (editor/delete/share/…) always wins over the log:
  // poll must never reopen the fullscreen log over it.
  if (modalOpen && logDialog.open) { try { logDialog.close(); } catch {} }
  logDialog.classList.toggle("isFullScreen", connected && !connectionLogCompact);
  $("expandLog").hidden = !connected;
  $("expandLog").textContent = connectionLogCompact ? "Expand" : "Minimize";
  $("expandLog").setAttribute("aria-expanded", String(connected && !connectionLogCompact));
  $("reconnectConnection").hidden = !connected;
  // Keep its space when unused so the header does not shift on connect.
  $("reopenConnectionLog").classList.toggle("isUnused", !(showConnectionLog && connectionLogDismissed));
  const logStatus = $("logConnectionState");
  logStatus.textContent = { disconnected: "READY", connecting: "CONNECTING", verifying: "VERIFYING", reconnecting: "RECONNECTING", connected: latestStatus?.health?.state === "healthy" ? "CONNECTED" : "CONNECTED", degraded: "NEEDS ATTENTION", error: "CONNECTION FAILED", stopping: "DISCONNECTING" }[connectionState] || connectionState.toUpperCase();
  logStatus.dataset.state = connectionState;
  if (!showConnectionLog) connectionLogCompact = true;
  if (shouldShowLog && !logDialog.open) {
    // Non-modal show() + focus restore: connecting must not steal
    // keyboard focus from wherever the user is (some engines focus
    // the first control inside a shown dialog). Only an explicit
    // reopen moves focus in.
    const focusBeforeLog = document.activeElement;
    try { logDialog.show(); } catch { logDialog.showModal(); }
    if (!focusLogOnOpen && focusBeforeLog && focusBeforeLog !== document.body &&
        document.activeElement !== focusBeforeLog)
      focusBeforeLog.focus?.({ preventScroll: true });
    if (focusLogOnOpen) {
      focusLogOnOpen = false;
      document.getElementById("closeConnectionLog")?.focus?.({ preventScroll: true });
    }
  }
  if (!shouldShowLog && logDialog.open) logDialog.close();
  renderQuality();
  renderDnsCache();
}

/* ---------- connection quality: real status.quality only ---------- */
let qualityHistory = []; // {t, latencyMs, bytesUp, bytesDown} real samples
let lastQualitySampleAt = 0;
function qualityUptimeSec(quality, now = Date.now()) {
  if (Number.isFinite(Number(quality?.uptimeSec)) && quality?.uptimeSec !== null && quality?.uptimeSec !== undefined)
    return Number(quality.uptimeSec);
  const connectedAt = quality?.connectedAt;
  if (connectedAt === null || connectedAt === undefined) return null;
  const stamp = typeof connectedAt === "number"
    ? (connectedAt < 1e12 ? connectedAt * 1000 : connectedAt)
    : Date.parse(connectedAt);
  return Number.isFinite(stamp) ? Math.max(0, (now - stamp) / 1000) : null;
}
function sparklinePoints(samples, width, height, key = "latencyMs") {
  const values = samples.map((s) => Number(s?.[key])).filter(Number.isFinite);
  if (values.length < 2) return [];
  const min = Math.min(...values), max = Math.max(...values);
  const span = max - min || 1;
  return samples
    .filter((s) => Number.isFinite(Number(s?.[key])))
    .map((s, i, list) => [
      list.length === 1 ? width / 2 : (i / (list.length - 1)) * (width - 4) + 2,
      height - 3 - ((Number(s[key]) - min) / span) * (height - 6),
    ]);
}
function drawQualitySparkline() {
  const canvas = document.getElementById?.("qualitySparkline");
  const empty = document.getElementById?.("qualityEmpty");
  if (!canvas) return;
  const points = sparklinePoints(qualityHistory, canvas.width || 520, canvas.height || 96);
  canvas.hidden = points.length < 2;
  if (empty) empty.hidden = points.length >= 2;
  if (points.length < 2) return;
  const ctx = canvas.getContext?.("2d");
  if (!ctx) return;
  let color = "#15803d";
  try {
    color = getComputedStyle(document.documentElement)
      .getPropertyValue("--accent").trim() || color;
  } catch {}
  ctx.clearRect(0, 0, canvas.width, canvas.height);
  ctx.beginPath();
  points.forEach(([x, y], i) => (i ? ctx.lineTo(x, y) : ctx.moveTo(x, y)));
  ctx.strokeStyle = color;
  ctx.lineWidth = 2;
  ctx.stroke();
  const [lx, ly] = points[points.length - 1];
  ctx.beginPath();
  ctx.arc(lx, ly, 3, 0, Math.PI * 2);
  ctx.fillStyle = color;
  ctx.fill();
  const latest = qualityHistory[qualityHistory.length - 1];
  canvas.setAttribute?.("aria-label",
    `Latency history graph, ${points.length} real probe samples, latest ${formatLatency(latest?.latencyMs) || "unknown"}`);
}
function renderQuality() {
  const panel = document.getElementById?.("qualityPanel");
  if (!panel) return;
  const quality = latestStatus?.quality;
  const running = ["connected", "degraded"].includes(connectionState);
  if (!quality || typeof quality !== "object") {
    panel.hidden = true;
    if (!running) qualityHistory = [];
    return;
  }
  panel.hidden = false;
  const set = (id, text) => {
    const el = document.getElementById?.(id);
    if (el) el.textContent = text ?? "—";
  };
  const latency = formatLatency(quality.lastProbeMs);
  const rate = Number(quality.probeSuccessRate);
  set("qualityLatency", latency
    ? latency + (Number.isFinite(rate) && quality.probeSuccessRate !== null && quality.probeSuccessRate !== undefined
        ? ` · ${Math.round(rate <= 1 ? rate * 100 : rate)}% probes ok` : "")
    : null);
  set("qualityUptime", formatDuration(qualityUptimeSec(quality)));
  set("qualityExitIp", [quality.exitIpv4, quality.exitIpv6].filter(Boolean).join(" · ") || null);
  const up = formatBytes(quality.bytesUp), down = formatBytes(quality.bytesDown);
  set("qualityBytes", quality.bytesAvailable === false || (!up && !down)
    ? null : `↑ ${up || "0 B"} · ↓ ${down || "0 B"}`);
  const scoreEl = document.getElementById?.("qualityScore");
  if (scoreEl) {
    const profile = savedProfiles.find((p) => p.id === activeProfileId);
    const score = profile?.qualityScore;
    scoreEl.textContent = Number.isFinite(Number(score)) && score !== null && score !== undefined
      ? "Quality " + Math.round(Number(score)) : "";
  }
  // Collect real samples while connected (throttled, capped).
  const now = Date.now();
  if (running && now - lastQualitySampleAt >= 1400 &&
      (Number.isFinite(Number(quality.lastProbeMs)) && quality.lastProbeMs !== null && quality.lastProbeMs !== undefined)) {
    lastQualitySampleAt = now;
    qualityHistory.push({
      t: now,
      latencyMs: Number(quality.lastProbeMs),
      bytesUp: Number(quality.bytesUp) || 0,
      bytesDown: Number(quality.bytesDown) || 0,
    });
    if (qualityHistory.length > 60) qualityHistory = qualityHistory.slice(-60);
  }
  if (!running && connectionState === "disconnected") qualityHistory = [];
  drawQualitySparkline();
}

/* DNS cache tile: shown only when the status payload carries real
 * dnsCache counters (Phase 2); absent/null hides it, never estimated. */
function renderDnsCache() {
  const tile = document.getElementById?.("dnsCachePanel");
  if (!tile) return;
  const dns = latestStatus?.dnsCache;
  if (!dns || typeof dns !== "object") { tile.hidden = true; return; }
  const num = (v) => (v === null || v === undefined || v === "" ||
    !Number.isFinite(Number(v)) ? null : Number(v));
  const queries = num(dns.queries), hits = num(dns.hits);
  const hitRate = num(dns.hitRate);
  const stale = num(dns.stale), servfail = num(dns.servfail);
  tile.hidden = false;
  const set = (id, text) => {
    const el = document.getElementById?.(id);
    if (el) el.textContent = text ?? "—";
  };
  set("dnsCacheHitRate", hitRate === null ? null
    : `${Math.round(hitRate <= 1 ? hitRate * 100 : hitRate)}% hit rate`);
  set("dnsCacheQueries", queries === null ? null
    : `${queries} queries · ${hits ?? "—"} hits`);
  set("dnsCacheStale", stale === null && servfail === null ? null
    : `${stale ?? "—"} stale · ${servfail ?? "—"} SERVFAIL`);
}
