"use strict";

/**
 * Saved-log viewer controller.
 * Loads persisted log files and handles level filtering, search, download and follow-latest behavior.
 */
let savedLogText = "",
  savedLogName = "",
  savedLogsBusy = false,
  lastLogFile = "";
/* Timeline view (Phase 3): group parsed lines by session=/attempt= and
 * surface attempt start / connected / degraded / reconnecting / failed
 * with durations from the line timestamps. Raw text stays available. */
function parseLogTimestamp(line) {
  const iso = /^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2}(?:\.\d+)?)(Z|[+-]\d{2}:?\d{2})?/.exec(line);
  if (iso) {
    const stamp = Date.parse(`${iso[1]}T${iso[2]}${iso[3] || ""}`);
    if (Number.isFinite(stamp)) return stamp;
  }
  const time = /^(\d{2}:\d{2}:\d{2}(?:\.\d+)?)/.exec(line);
  if (time) {
    const [h, m, sec] = time[1].split(":");
    return ((Number(h) * 60 + Number(m)) * 60 + Number(sec)) * 1000;
  }
  return null;
}
function classifyLogEvent(line) {
  const text = line.toLowerCase();
  // "Attempt 1 failed …; connected=0ms" and "disconnected" both contain
  // "connected", so failures and disconnects are recognised first.
  if (/attempt \d+ failed/.test(text)) return "failed";
  if (/connection state: (stopping|disconnected)/.test(text)) return "disconnected";
  if (/reconnect/.test(text)) return "reconnecting";
  if (/degraded|needs attention/.test(text)) return "degraded";
  if (/connected|verified|authenticated/.test(text)) return "connected";
  if (/failed|failure|error|unreachable|rejected/.test(text)) return "failed";
  if (/disconnect|stopped|stopping/.test(text)) return "disconnected";
  if (/starting|connecting|attempt/.test(text)) return "start";
  return null;
}
function parseLogTimeline(text) {
  const attempts = [];
  const byKey = new Map();
  for (const line of String(text || "").split("\n")) {
    if (!line.trim()) continue;
    const session = /session=([\w.-]+)/.exec(line)?.[1] || "session";
    const attempt = /attempt=(\d+)/.exec(line)?.[1] || "1";
    const key = session + "#" + attempt;
    if (!byKey.has(key)) {
      const entry = { session, attempt: Number(attempt), startAt: null,
        lastAt: null, events: [] };
      byKey.set(key, entry);
      attempts.push(entry);
    }
    const entry = byKey.get(key);
    const at = parseLogTimestamp(line);
    if (at !== null) {
      if (entry.startAt === null) entry.startAt = at;
      entry.lastAt = at;
    }
    const kind = classifyLogEvent(line);
    if (kind && !entry.events.some((e) => e.kind === kind && e.at === at))
      entry.events.push({ kind, at, line: line.trim() });
  }
  for (const entry of attempts) {
    if (!entry.events.length || entry.events[0].kind !== "start")
      entry.events.unshift({ kind: "start", at: entry.startAt, line: "" });
    entry.durationMs = entry.startAt !== null && entry.lastAt !== null
      ? Math.max(0, entry.lastAt - entry.startAt) : null;
    for (const event of entry.events)
      event.offsetMs = event.at !== null && entry.startAt !== null
        ? Math.max(0, event.at - entry.startAt) : null;
  }
  return attempts;
}
function renderSavedLogTimeline(lines) {
  const box = document.getElementById?.("savedLogTimeline");
  if (!box) return 0;
  const attempts = parseLogTimeline(lines.join("\n"));
  box.replaceChildren?.();
  const labels = { start: "Attempt started", connected: "Connected",
    degraded: "Degraded", reconnecting: "Reconnecting", failed: "Failed",
    disconnected: "Disconnected" };
  for (const attempt of attempts) {
    const section = document.createElement("section");
    section.className = "logTimelineAttempt";
    const heading = document.createElement("h3");
    heading.textContent = `Session ${attempt.session} · attempt ${attempt.attempt}` +
      (attempt.durationMs !== null && typeof formatDuration === "function"
        ? ` · ${formatDuration(attempt.durationMs / 1000)}` : "");
    section.append(heading);
    const list = document.createElement("ol");
    list.className = "logTimelineEvents";
    for (const event of attempt.events) {
      const item = document.createElement("li");
      item.dataset.kind = event.kind;
      const when = event.offsetMs !== null && typeof formatDuration === "function"
        ? `+${formatDuration(event.offsetMs / 1000)}` : "";
      item.textContent = [labels[event.kind] || event.kind, when]
        .filter(Boolean).join(" · ");
      if (event.line) item.title = event.line;
      list.append(item);
    }
    section.append(list);
    box.append(section);
  }
  if (!attempts.length) {
    const empty = document.createElement("p");
    empty.className = "notice";
    empty.textContent = "No session/attempt timeline in this log yet.";
    box.append(empty);
  }
  return attempts.length;
}
function renderSavedLog() {
  const query = $("searchSavedLogs").value.toLowerCase(),
    level = $("savedLogLevel").value;
  const { rows, hidden } = logRows(savedLogText, {
    query,
    level: level === "all" ? "ALL" : level,
    details: document.getElementById?.("savedLogDetails")?.checked === true,
  });
  const lines = rows.map((row) => {
    const failure = describeLogFailure(row);
    return failure && row.count > 1
      ? `${row.line}\n    ↳ ${failure.title}: ${failure.reason}`
      : row.line;
  });
  if (hidden) lines.push(`(${hidden} line${hidden === 1 ? "" : "s"} hidden; turn on Show details to see all)`);
  $("savedLogsText").textContent =
    rows.length ? lines.join("\n") : "No matching log messages.";
  const view = document.getElementById?.("savedLogView")?.value || "timeline";
  let attempts = 0;
  try { attempts = renderSavedLogTimeline(rows.map((row) => row.line)); } catch { attempts = 0; }
  const timeline = document.getElementById?.("savedLogTimeline");
  const showTimeline = view === "timeline" && attempts > 0;
  if (timeline) timeline.hidden = !showTimeline;
  $("savedLogsText").hidden = showTimeline;
  if ($("followSavedLogs").checked)
    $("savedLogsText").scrollTop = $("savedLogsText").scrollHeight;
}
async function readSavedLog() {
  const name = $("savedLogFiles").value;
  if (!name) {
    savedLogText = "";
    savedLogName = "";
    $("savedLogsText").textContent =
      "No logs yet. Start a connection to create a log file.";
    $("downloadSavedLog").disabled = true;
    return;
  }
  const file = await api("logs/read", { name });
  savedLogText = file.text;
  savedLogName = file.name;
  $("downloadSavedLog").disabled = false;
  renderSavedLog();
}
async function refreshSavedLogs() {
  if (savedLogsBusy) return;
  savedLogsBusy = true;
  try {
    const data = await api("logs"),
      previous = $("savedLogFiles").value;
    $("logDirectory").value = data.directory;
    const signature = JSON.stringify(
      data.files.map((file) => [file.name, Math.ceil(file.size / 1024)]),
    );
    if ($("savedLogFiles").dataset.signature !== signature) {
      $("savedLogFiles").dataset.signature = signature;
      $("savedLogFiles").replaceChildren();
      for (const file of data.files) {
        const option = document.createElement("option");
        option.value = file.name;
        option.textContent =
          file.name + " · " + Math.ceil(file.size / 1024) + " KiB";
        $("savedLogFiles").append(option);
      }
    }
    const selected =
      $("followSavedLogs").checked &&
      data.files.some((f) => f.name === lastLogFile)
        ? lastLogFile
        : previous;
    if (data.files.some((f) => f.name === selected))
      $("savedLogFiles").value = selected;
    refreshDropdowns();
    await readSavedLog();
    $("savedLogsStatus").textContent =
      data.files.length +
      " saved log file(s). " +
      ($("followSavedLogs").checked
        ? "Following latest connection."
        : "Viewing selected file.");
  } catch (error) {
    $("savedLogsStatus").textContent = "Logs unavailable: " + error.message;
  } finally {
    savedLogsBusy = false;
  }
}
$("logsNav").onclick = () => {
  if (!$("logsDialog").open) {
    if (typeof openDialog === "function") openDialog($("logsDialog"), "closeSavedLogs");
    else $("logsDialog").showModal();
  }
  refreshSavedLogs();
};
$("closeSavedLogs").onclick = () => $("logsDialog").close();
$("refreshSavedLogs").onclick = refreshSavedLogs;
$("savedLogFiles").onchange = async () => {
  $("followSavedLogs").checked = false;
  try {
    await readSavedLog();
  } catch (error) {
    $("savedLogsStatus").textContent = error.message;
  }
};
$("searchSavedLogs").oninput = renderSavedLog;
$("savedLogLevel").onchange = renderSavedLog;
if (document.getElementById?.("savedLogDetails"))
  $("savedLogDetails").onchange = renderSavedLog;
$("downloadSavedLog").onclick = () => {
  if (savedLogName)
    downloadShareBlob(
      new Blob([savedLogText], { type: "text/plain;charset=utf-8" }),
      savedLogName,
    );
};
$("copyLogFolder").onclick = async () => {
  try {
    await navigator.clipboard.writeText($("logDirectory").value);
    $("savedLogsStatus").textContent = "Log folder path copied.";
  } catch {
    $("logDirectory").focus();
    $("logDirectory").select();
    $("savedLogsStatus").textContent =
      "Select and copy the folder path manually.";
  }
};

{
  const view = document.getElementById?.("savedLogView");
  if (view && !view.dataset?.timelineWired) {
    if (view.dataset) view.dataset.timelineWired = "1";
    view.addEventListener?.("change", renderSavedLog);
  }
}
