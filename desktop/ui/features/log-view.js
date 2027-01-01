"use strict";

/**
 * Readable log rows.
 * Hides routine core output, folds repeated failures into one row and gives
 * known failures a plain reason. "Show details" always shows every line.
 */
// Files saved before 11.0.1 carry the helper's line inside a second header.
const HELPER_WRAPPER = /^\S+ \[[A-Z]+\] \[HELPER\] \[session=[^\]]*\] (?=\d{4}-\d\d-\d\dT\S+ \[)/;
// Xray repeats the time and level in front of its own message.
const CORE_STAMP = /^\d{4}\/\d\d\/\d\d \d\d:\d\d:\d\d(?:\.\d+)? \[(?:Debug|Info|Warning|Error)\] /;

function parseLogLine(raw) {
  const line = String(raw).replace(HELPER_WRAPPER, "");
  const empty = { time: "", level: "", component: "", session: "", attempt: 0, code: "", text: line };
  const m = line.match(/^(\S+)\s+\[(INFO|WARN|ERROR|DEBUG)\]\s*(.*)$/);
  if (!m) return empty;
  let time = m[1];
  if (time.includes("T")) {
    const date = new Date(time);
    time = Number.isNaN(date.getTime()) ? time.slice(11, 19) : date.toTimeString().slice(0, 8);
  }
  // "[COMPONENT] [session=… attempt=… code=…] message"
  const tagged = m[3].match(/^\[([A-Z0-9_/-]+)\]\s*(?:\[(session=[^\]]*)\]\s*)?(.*)$/);
  const ids = tagged?.[2] || "";
  const id = (name) => ids.match(new RegExp(`(?:^| )${name}=(\\S+)`))?.[1] || "";
  return {
    time, level: m[2], component: tagged?.[1] || "", session: id("session"),
    attempt: Number(id("attempt")) || 0, code: id("code"),
    text: (tagged ? tagged[3] : m[3]).replace(CORE_STAMP, ""),
  };
}
/* Output of the networking cores and the periodic counters: useful for a
 * support request, noise for everyone else. Warnings and errors show, except
 * the notices Xray prints as warnings at every start. */
function isRoutineLog(entry) {
  if (entry.level === "WARN" && /^CORE\//.test(entry.component) &&
      /^(common\/errors: .*\bis deprecated\b|core: Xray \S+ started$)/.test(entry.text)) return true;
  return ["INFO", "DEBUG"].includes(entry.level) &&
    /^(CORE\/|TUN\/STD|HEARTBEAT$|SSH-FORWARD$)/.test(entry.component);
}
/* "Attempt 3 failed after 20ms; connected=0ms: reason [CODE: what to do]" */
function attemptFailure(entry) {
  if (entry.component !== "CONNECT" || !entry.code) return null;
  const m = entry.text.match(/^Attempt \d+ failed after [^;]*; connected=(\d+)ms: (.*)$/);
  return m ? { reason: m[2].replace(/\s*\[E-[A-Z-]+: [^\]]*\]$/, ""), connectedMs: Number(m[1]) } : null;
}
/* Returns {rows: [{line, entry, count, failure}], hidden, counts per level}. */
function logRows(text, { details = false, level = "ALL", query = "" } = {}) {
  let rows = String(text || "").split("\n").filter((line) => line.trim())
    .map((line) => {
      const entry = parseLogLine(line);
      return { line: line.replace(HELPER_WRAPPER, ""), entry, count: 1, failure: attemptFailure(entry) };
    });
  const total = rows.length;
  // A search looks through everything, so nothing seems to be missing.
  if (!details && !query) rows = foldClosedStreams(foldFailures(rows.filter((row) => !isRoutineLog(row.entry))));
  const hidden = total - rows.length;
  const wanted = query.trim().toLowerCase();
  rows = rows.filter((row) => !wanted || row.line.toLowerCase().includes(wanted));
  const counts = { ALL: rows.length, INFO: 0, WARN: 0, ERROR: 0 };
  for (const row of rows) if (row.entry.level in counts) counts[row.entry.level]++;
  return { hidden, counts, rows: rows.filter((row) => level === "ALL" || row.entry.level === level) };
}
/* "Attempt 5" above the first line of each new attempt, else "". The first
 * attempt needs no heading unless others came before it. */
function attemptHeading(entry, previous) {
  if (!entry.attempt) return "";
  const key = entry.session + "#" + entry.attempt;
  if (previous.key === key) return "";
  const first = !previous.key;
  previous.key = key;
  return first && entry.attempt === 1 ? "" : `Attempt ${entry.attempt}`;
}
/* Reading older lines pauses auto-scroll; returning to the end resumes it.
 * A resize or new lines also move the view, but are not the reader's choice. */
function followAfterScroll(before, now, following) {
  if (now.height - now.top - now.view < 8) return true;
  const resized = before.height !== now.height || before.view !== now.view;
  return following && !(now.top < before.top && !resized);
}
/* [label, value] pairs above the expanded log; only what is known. */
function logOverviewItems(status, state, now = Date.now()) {
  if (!status) return [];
  const quality = status.quality || {};
  const items = [["Server", status.connection?.server]];
  if (["connected", "degraded"].includes(state)) items.push(
    ["Connected for", formatDuration(quality.uptimeSec ?? NaN)],
    ["Downloaded", quality.bytesAvailable ? formatBytes(quality.bytesDown) : null],
    ["Uploaded", quality.bytesAvailable ? formatBytes(quality.bytesUp) : null],
    ["Delay", formatLatency(quality.probeRttP50Ms)],
    ["Last verified", status.health?.verifiedAt ? formatAgo(status.health.verifiedAt, now) : null],
  );
  else if (state === "reconnecting") {
    const retry = retryProgress(status, now);
    items.push(["Reconnecting", retry.count], ["Next step", retry.wait]);
  }
  return items.filter(([, value]) => value);
}
/* The same failure several times in a row becomes one row with a count, and
 * the steps of the earlier attempts are left out. */
function foldFailures(rows) {
  const signature = (row) =>
    [row.entry.session, row.entry.code, row.failure.reason.replace(/\d+/g, "#")].join("|");
  const drop = new Set();
  const skippedAttempts = new Set();
  let last = null;
  for (const row of rows) {
    if (row.failure) {
      const same = last && row.failure.connectedMs === 0 && signature(last) === signature(row);
      if (same) {
        row.count = last.count + 1;
        drop.add(last);
        skippedAttempts.add(last.entry.session + "#" + last.entry.attempt);
      }
      last = row;
    } else if (last && row.entry.component === "SESSION" && row.entry.level === "ERROR" && row.entry.code === last.entry.code) {
      drop.add(row); // repeats the reason of the last attempt
    } else if (/^Connected in /.test(row.entry.text)) last = null;
  }
  return rows.filter((row) => !drop.has(row) &&
    !(row.entry.attempt && row.entry.component !== "SESSION" &&
      skippedAttempts.has(row.entry.session + "#" + row.entry.attempt)));
}
/* When a server or network drops its open connections, or stops answering new
 * ones, the core prints one warning for each. Closed connections of the same
 * second, and timeouts without a minute's pause, become one row with a count. */
const CLOSED_STREAM = /^\[\d+\] .*failed to (?:process outbound traffic|handle UDP input) > .*(?:unexpected EOF|connection reset by peer|broken pipe|closed pipe)$/;
// Only time and network errors: a refused sign-in or path must stay visible.
const UNREACHABLE = /^\[\d+\] .*failed to process outbound traffic > .*(?:i\/o timeout|operation was canceled|network is unreachable|no route to host)\] > common\/retry: all retry attempts failed$/;
const clockSeconds = (time) => time.split(":").reduce((sum, part) => sum * 60 + Number(part), 0);
// SSH mode: one line for each connection that waited during an interruption.
const INTERRUPTED = /^SSH forwarding to .+ failed \(SOCKS reply \d+\): (?:Disconnected|timed out after \d+s|all SSH pool sessions are closed)$/;
/* Adds the row to the group of the same kind and session, unless a minute
 * passed since its last line. True when the group took it. */
function joinGroup(groups, kind, row) {
  const { entry } = row, group = groups[kind];
  if (group && group.entry.session === entry.session &&
      Math.abs(clockSeconds(entry.time) - clockSeconds(group.until)) <= 60) {
    group.count++;
    group.until = entry.time;
    return true;
  }
  groups[kind] = row;
  row[kind] = true;
  row.until = entry.time;
  return false;
}
function foldClosedStreams(rows) {
  let burst = null;
  const groups = {};
  return rows.filter((row) => {
    const { entry } = row;
    if (entry.component === "SOCKS" && INTERRUPTED.test(entry.text))
      return !joinGroup(groups, "interrupted", row);
    if (!/^CORE\//.test(entry.component)) return true;
    if (UNREACHABLE.test(entry.text)) return !joinGroup(groups, "unreachable", row);
    if (!CLOSED_STREAM.test(entry.text)) return true;
    if (burst && burst.entry.time === entry.time && burst.entry.session === entry.session) {
      burst.count++;
      return false;
    }
    burst = row;
    row.closedStream = true;
    return true;
  });
}
/* {title, reason} for a failed attempt, in plain words. */
function describeLogFailure(row) {
  if (row.interrupted) return {
    title: row.count > 1 ? `${row.count} app connections could not be opened` : "An app connection could not be opened",
    reason: "the SSH connection was interrupted, or the destination did not answer" +
      (row.until === row.entry.time ? "." : ` (${row.entry.time} to ${row.until}).`),
    fix: "Apps usually try again by themselves.",
  };
  if (row.unreachable) return {
    title: row.count > 1 ? `${row.count} app connections got no answer` : "An app connection got no answer",
    reason: row.until === row.entry.time
      ? "the server could not be reached in time."
      : `the server could not be reached in time (${row.entry.time} to ${row.until}).`,
    fix: "TunnelNest keeps checking, and reconnects if this continues.",
  };
  if (row.closedStream) return {
    title: row.count > 1 ? `${row.count} app connections were cut` : "An app connection was cut",
    reason: "the server or the network closed them, not TunnelNest.".replace("them", row.count > 1 ? "them" : "it"),
    fix: "Apps normally reconnect by themselves. The VPN stays on.",
  };
  if (!row.failure) return null;
  const known = typeof failureAdvice === "function" ? failureAdvice(row.entry.code, row.failure.reason) : null;
  const title = row.failure.connectedMs > 0
    ? "Connection lost"
    : row.count > 1 ? `Failed ${row.count} times` : "Connection failed";
  return { title, reason: known?.text || row.failure.reason, fix: known?.fix || "" };
}
if (typeof module !== "undefined" && module.exports)
  module.exports = { parseLogLine, isRoutineLog, logRows, describeLogFailure, attemptHeading, followAfterScroll, logOverviewItems };
