"use strict";

/**
 * The connection log under the graph. Expand fills the window with it.
 */
let connectionLogExpanded = false;

/* Log level filter: real lines are "timestamp [LEVEL] [COMPONENT] msg". */
let logLevelFilter = "ALL";
/* What the log shows now, after folding, level and search. */
function visibleLog() {
  return logRows(lastLogs.slice(clearOffset), {
    level: logLevelFilter,
    query: document.getElementById("logSearch")?.value || "",
    details: document.getElementById("logDetails")?.checked === true,
  });
}
function filteredLogText() {
  return visibleLog().rows.map((row) => row.line).join("\n");
}
/* "Failed 4 times: the server did not answer" above the technical line. */
function appendLogFailure(body, row) {
  const failure = describeLogFailure(row);
  if (!failure) return false;
  const summary = document.createElement("strong");
  summary.className = "logSummary";
  summary.textContent = `${failure.title}: ${failure.reason}`;
  const fix = document.createElement("span");
  fix.className = "logFix"; fix.textContent = failure.fix;
  const detail = document.createElement("span");
  detail.className = "logDetail"; detail.textContent = row.entry.text;
  body.append(summary, ...(failure.fix ? [fix] : []), detail);
  return true;
}
function renderLogs() {
  const box = document.getElementById("logs");
  if (!box) return;
  const { rows, hidden, counts } = visibleLog();
  document.querySelectorAll("[data-log-level]").forEach((chip) => {
    if (chip.dataset) chip.dataset.count = counts[chip.dataset.logLevel] ?? "";
  });
  const text = rows.map((row) => row.line).join("\n");
  const note = document.getElementById("logHidden");
  if (note) note.textContent = hidden ? `${hidden} line${hidden === 1 ? "" : "s"} hidden` : "";
  const fallback = text
    ? text
    : lastLogs.slice(clearOffset)
      ? "No matching lines in the current log."
      : "Waiting for core output…";
  // Guarded so stub-DOM tests keep the plain-text behaviour.
  if (!text || typeof document.createElement !== "function" || typeof document.createDocumentFragment !== "function" || !box.replaceChildren) {
    box.textContent = fallback;
    return;
  }
  const fragment = document.createDocumentFragment
    ? document.createDocumentFragment() : null;
  const host = fragment || box;
  if (!fragment) box.replaceChildren();
  const previous = { key: "" };
  for (const row of rows) {
    const { line, entry: parsed } = row;
    const headingText = attemptHeading(parsed, previous);
    if (headingText) {
      const heading = document.createElement("div");
      heading.className = "logAttempt"; heading.textContent = headingText;
      host.append(heading);
    }
    const block = document.createElement("div");
    block.className = "logBlock";
    block.dataset.level = parsed.level;
    block.dataset.component = parsed.component;
    if (/^Connected in /.test(parsed.text)) block.dataset.success = "true";
    const time = document.createElement("span");
    time.className = "logTime"; time.textContent = parsed.time;
    const level = document.createElement("span");
    level.className = "logLevel"; level.textContent = parsed.level || "LOG";
    const body = document.createElement("span");
    body.className = "logText";
    const message = document.createElement("span");
    message.className = "logMessage";
    if (!appendLogFailure(message, row)) message.textContent = parsed.text;
    if (parsed.component) {
      const tag = document.createElement("span");
      tag.className = "logComponent"; tag.textContent = parsed.component;
      body.append(tag);
    }
    body.append(message);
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
function scrollLogToEnd() {
  const box = document.getElementById("logs");
  if (box) box.scrollTop = box.scrollHeight;
}
function setLogFollowing(on) {
  const follow = document.getElementById("followLogs");
  if (follow) follow.checked = on;
  const jump = document.getElementById("jumpToLatest");
  if (jump) jump.hidden = on;
  if (on) scrollLogToEnd();
}
{
  const box = document.getElementById("logs");
  const measure = () => ({ top: box.scrollTop, height: box.scrollHeight, view: box.clientHeight });
  let before = { top: 0, height: 0, view: 0 };
  box?.addEventListener?.("scroll", () => {
    const now = measure();
    const following = document.getElementById("followLogs")?.checked === true;
    const next = followAfterScroll(before, now, following);
    before = now;
    if (next !== following) setLogFollowing(next);
  });
  const follow = document.getElementById("followLogs");
  follow?.addEventListener?.("change", () => setLogFollowing(follow.checked));
  document.getElementById("jumpToLatest")?.addEventListener?.("click", () => setLogFollowing(true));
}
/* Expanding fills the window; the reader stays at the end if they were there. */
function setLogExpanded(expanded) {
  connectionLogExpanded = expanded;
  updateDashboard();
  if (document.getElementById("followLogs")?.checked) scrollLogToEnd();
}
function renderLogOverview() {
  const list = document.getElementById("logOverview");
  if (!list?.replaceChildren || typeof document.createElement !== "function") return;
  const items = !connectionLogExpanded ? [] : logOverviewItems(latestStatus, connectionState);
  list.hidden = !items.length;
  list.replaceChildren(...items.map(([label, value]) => {
    const cell = document.createElement("div");
    const name = document.createElement("dt"), text = document.createElement("dd");
    name.textContent = label; text.textContent = value; text.title = value;
    cell.append(name, text);
    return cell;
  }));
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
document.getElementById("logDetails")?.addEventListener?.("change", renderLogs);
{
  const copy = document.getElementById("copyLog");
  if (copy) copy.onclick = async () => {
    const text = filteredLogText();
    const lines = text ? text.split("\n").filter(Boolean).length : 0;
    try {
      await navigator.clipboard.writeText(text);
      if (typeof showOperationMessage === "function")
        showOperationMessage("Log copied (" + lines + " lines)", "success");
      copy.textContent = "Copied";
      setTimeout(() => { copy.textContent = "Copy"; }, 1600);
    } catch {
      if (typeof showOperationMessage === "function")
        showOperationMessage("Could not copy the log from this window.", "error");
    }
  };
}

function connectionLogShown() {
  return uiPrefs.connectionLog !== "hidden" && !$("homePage").hidden;
}
async function showConnectionLog(shown) {
  if (!shown) connectionLogExpanded = false;
  await setPref("connectionLog", shown ? "shown" : "hidden");
  renderConnectionLog();
  if (!shown) return $("reopenConnectionLog").focus?.({ preventScroll: true });
  if ($("homePage").hidden) showPage("home");
  $("connectionLog").scrollIntoView?.({ block: "nearest" });
  $("logSearch").focus?.({ preventScroll: true });
  if (document.getElementById("followLogs")?.checked) scrollLogToEnd();
}
function renderConnectionLog() {
  const card = $("connectionLog"), hidden = uiPrefs.connectionLog === "hidden";
  card.hidden = hidden;
  $("reopenConnectionLog").hidden = !hidden;
  card.classList.toggle("isFullScreen", connectionLogExpanded);
  if (card.dataset) card.dataset.state = connectionState;
  const expandLabel = connectionLogExpanded ? "Collapse (Esc)" : "Expand";
  $("expandLog").title = expandLabel;
  $("expandLog").setAttribute("aria-label", expandLabel);
  $("expandLog").setAttribute("aria-expanded", String(connectionLogExpanded));
  renderLogOverview();
  $("reconnectConnection").hidden = !["connected", "degraded"].includes(connectionState);
  const logStatus = $("logConnectionState");
  // Connected, but the last check through the tunnel failed.
  const logState = connectionState === "connected" && latestStatus?.health?.state === "degraded" ? "degraded" : connectionState;
  logStatus.textContent = { disconnected: "READY", connecting: "CONNECTING", verifying: "VERIFYING", reconnecting: "RECONNECTING", connected: "CONNECTED", degraded: "NEEDS ATTENTION", error: "CONNECTION FAILED", stopping: "DISCONNECTING" }[logState] || logState.toUpperCase();
  logStatus.dataset.state = logState;
}
