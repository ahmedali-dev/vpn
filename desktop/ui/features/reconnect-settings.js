"use strict";

/**
 * Reconnect settings form.
 * Seconds in the form, milliseconds in storage. Nothing counts as saved until
 * the control service has confirmed it.
 */
const RECONNECT_DEFAULT_LONGEST_S = 60;

/* Form text -> {values} to store, or {error, field}. */
function parseReconnectForm({ attempts, mode, seconds }) {
  const number = (text) => (String(text).trim() === "" ? NaN : Number(String(text).trim().replace(",", ".")));
  const max = number(attempts), wait = number(seconds);
  if (!Number.isInteger(max) || max < 0 || max > 1000)
    return { field: "attempts", error: "Maximum attempts must be a whole number from 0 to 1000." };
  const fixed = mode === "fixed", least = fixed ? 0.5 : 2;
  if (!(wait >= least && wait <= 600))
    return { field: "seconds", error: `The wait must be from ${least} to 600 seconds.` };
  const ms = Math.round(wait * 1000);
  return { values: { maxAttempts: max, intervalMs: fixed ? ms : 0, maxDelayMs: fixed ? 0 : ms } };
}
/* Stored values -> form text. */
function reconnectFormValues(prefs) {
  const interval = Number(prefs.reconnectIntervalMs) || 0;
  const longest = Number(prefs.reconnectMaxDelayMs) || RECONNECT_DEFAULT_LONGEST_S * 1000;
  return {
    attempts: String(Number(prefs.reconnectMaxAttempts) || 0),
    mode: interval ? "fixed" : "growing",
    seconds: String((interval || longest) / 1000),
  };
}
/* One sentence that says what will happen. */
function describeReconnect({ maxAttempts, intervalMs, maxDelayMs }) {
  const s = (ms) => `${ms / 1000} s`;
  let pace;
  if (intervalMs) pace = `Tries again every ${s(intervalMs)}`;
  else {
    const longest = (maxDelayMs || RECONNECT_DEFAULT_LONGEST_S * 1000) / 1000;
    const waits = [];
    for (let wait = 2; wait < longest && waits.length < 5; wait *= 2) waits.push(wait);
    pace = `Waits about ${[...waits, longest].join(", ")} s between attempts`;
  }
  return `${pace}, ${maxAttempts ? `and stops after ${maxAttempts} failed attempt${maxAttempts === 1 ? "" : "s"}` : "until it connects or you stop it"}.`;
}

let reconnectDirty = false;
function readReconnectForm() {
  return parseReconnectForm({
    attempts: $("reconnectMaxPref").value,
    mode: $("reconnectModePref").value,
    seconds: $("reconnectDelayPref").value,
  });
}
function renderReconnectForm() {
  const fixed = $("reconnectModePref").value === "fixed";
  $("reconnectDelayName").textContent = fixed ? "Wait (seconds)" : "Longest wait (seconds)";
  $("reconnectDelayPref").min = fixed ? "0.5" : "2";
  const { values, error, field } = readReconnectForm();
  $("reconnectMaxPref").setAttribute("aria-invalid", String(field === "attempts"));
  $("reconnectDelayPref").setAttribute("aria-invalid", String(field === "seconds"));
  $("reconnectPreview").textContent = error || describeReconnect(values);
  $("reconnectRefusedNote").textContent = fixed
    ? "Your wait is always used exactly. If a server keeps refusing, a longer wait may help: some servers limit logins."
    : "A server that refuses the login gets a pause of at least 5 seconds.";
  $("reconnectPreview").className = error ? "notice error" : "notice";
  $("saveReconnect").disabled = !!error || !reconnectDirty;
}
/* Shows the stored values, unless there are unsaved edits. */
function syncReconnectForm() {
  if (reconnectDirty || !document.getElementById?.("reconnectModePref")) return;
  const form = reconnectFormValues(uiPrefs);
  $("reconnectMaxPref").value = form.attempts;
  $("reconnectModePref").value = form.mode;
  $("reconnectDelayPref").value = form.seconds;
  renderReconnectForm();
}
function reconnectEdited() {
  reconnectDirty = true;
  $("reconnectStatus").className = "notice";
  $("reconnectStatus").textContent = "Not saved yet.";
  renderReconnectForm();
}
async function saveReconnect() {
  const { values, error } = readReconnectForm();
  if (error) return renderReconnectForm();
  const status = $("reconnectStatus");
  status.className = "notice";
  status.textContent = "Saving…";
  $("saveReconnect").disabled = true;
  try {
    const result = await api("settings/reconnect", values);
    for (const key of ["reconnectMaxAttempts", "reconnectIntervalMs", "reconnectMaxDelayMs"])
      uiPrefs[key] = result.prefs[key];
    reconnectDirty = false;
    status.className = "notice success";
    status.textContent = !isRunning() ? "✓ Saved."
      : result.profileOverrides ? "✓ Saved. The active profile has its own reconnect options, which stay in use."
        : result.applied ? "✓ Saved and applied to the current connection."
          : "✓ Saved. Applies from the next connection.";
  } catch (failure) {
    status.className = "notice error";
    status.textContent = `Not saved: ${failure.message} Your previous settings are still in use.`;
  }
  renderReconnectForm();
}
if (typeof module !== "undefined" && module.exports) {
  module.exports = { parseReconnectForm, reconnectFormValues, describeReconnect };
} else if (document.getElementById?.("saveReconnect")) {
  $("reconnectMaxPref").oninput = reconnectEdited;
  $("reconnectDelayPref").oninput = reconnectEdited;
  $("reconnectModePref").onchange = () => {
    $("reconnectDelayPref").value = $("reconnectModePref").value === "fixed" ? "5" : String(RECONNECT_DEFAULT_LONGEST_S);
    reconnectEdited();
  };
  $("saveReconnect").onclick = saveReconnect;
  for (const id of ["reconnectMaxPref", "reconnectDelayPref"])
    $(id).onkeydown = (event) => { if (event.key === "Enter" && !$("saveReconnect").disabled) saveReconnect(); };
}
