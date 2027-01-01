"use strict";

/**
 * SNI host names: cleaning what people paste, checking it, and the names used
 * before. No page access, so every rule is tested without a window.
 */
const SNI_EXAMPLE = "web.example.com";
const SNI_RECENT_KEY = "tunnelnest.recentSni";
const SNI_RECENT_SHOWN = 4;

/* "https://Web.Example.com:443/path" -> "web.example.com" */
function cleanHost(text) {
  const host = String(text || "").trim()
    .replace(/^[a-z][a-z0-9+.-]*:\/\//i, "")
    .replace(/^[^/@]*@/, "")
    .replace(/[/?#:\s].*$/s, "")
    .replace(/\.$/, "")
    .toLowerCase();
  // Names with other letters travel as "xn--…".
  if (/[^\x00-\x7f]/.test(host))
    try { return new URL("http://" + host).hostname; } catch {}
  return host;
}
function validHost(host) {
  return host.length <= 253 && /[a-z]/.test(host) &&
    /^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(host);
}
/* {tone: "" | "good" | "bad", text} shown under the field while typing. */
function describeHost(text, automatic = "") {
  const host = cleanHost(text);
  if (!host) return {
    tone: "",
    text: automatic ? `Empty: ${automatic} is sent.` : "Empty: the server's own name is used.",
  };
  return validHost(host)
    ? { tone: "good", text: "✓ Valid host name" }
    : { tone: "bad", text: `Write a name such as ${SNI_EXAMPLE}` };
}
/* Names used before, newest first, then those of the saved servers. */
function recentHosts(stored, profiles, current = "") {
  const all = [...(Array.isArray(stored) ? stored : []), ...profiles.map((p) => p.sni)];
  return [...new Set(all.map((host) => cleanHost(host)))]
    .filter((host) => validHost(host) && host !== cleanHost(current))
    .slice(0, SNI_RECENT_SHOWN);
}
function storedHosts() {
  try { return JSON.parse(localStorage.getItem(SNI_RECENT_KEY) || "[]"); } catch { return []; }
}
function rememberHost(text) {
  const host = cleanHost(text);
  if (!validHost(host)) return;
  const hosts = [host, ...storedHosts().filter((old) => old !== host)].slice(0, 12);
  try { localStorage.setItem(SNI_RECENT_KEY, JSON.stringify(hosts)); } catch {}
}
if (typeof module !== "undefined" && module.exports)
  module.exports = { cleanHost, validHost, describeHost, recentHosts };
