"use strict";

/**
 * Main screen: fills the facts, the details and the buttons from the last
 * status. The state card and the graph are drawn by tunnel-panel.js.
 */
const NO_VALUE = "–";
const TLS_VERSIONS = { auto: "Automatic", "tls1.2": "TLS 1.2 only", "tls1.3": "TLS 1.3 only" };

/* The server the window is about: the chosen one while connected. */
function shownProfile() {
  return savedProfiles.find((p) => p.id === (isRunning() ? activeProfileId : selectedProfileId));
}
function connectLabel(selected) {
  if (connectionState === "stopping") return "Disconnecting…";
  if (["connecting", "verifying"].includes(connectionState)) return "Cancel";
  if (isRunning()) return "Disconnect";
  return selected ? "Connect" : "Add a server";
}
function setText(id, text) {
  const el = document.getElementById(id);
  const shown = text ?? NO_VALUE;
  if (el && el.textContent !== shown) el.textContent = shown;
}
/* Delay, time, data and cuts of this connection. */
function renderFacts(status) {
  const quality = status?.quality || {};
  const live = ["connected", "degraded", "verifying"].includes(connectionState);
  const data = quality.bytesAvailable
    ? formatBytes(Number(quality.bytesUp || 0) + Number(quality.bytesDown || 0)) : null;
  setText("liveDelay", live ? formatLatency(quality.probeRttP50Ms) : null);
  setText("summaryUptime", live ? formatDuration(quality.uptimeSec ?? NaN) : null);
  setText("liveData", isRunning() ? data : null);
  setText("liveCuts", isRunning() && status ? String(status.interruptions ?? 0) : null);
  setText("liveExit", live ? quality.exitIpv4 || quality.exitIpv6 || "Not checked" : null);
  // A passing check must not hide that some connections failed just now.
  const failed = Number(status?.transportErrors?.recentUpstreamFailures) || 0;
  setText("liveVerified", live
    ? [formatAgo(status?.health?.verifiedAt), failed && `${failed} recent connection failures`].filter(Boolean).join(" · ")
    : null);
}
function renderDetails(selected, tun) {
  const args = isRunning() && lastStartedArgs.length ? lastStartedArgs : selected?.args || [];
  const flag = (name) => args[args.indexOf(name) + 1];
  const value = (name) => (args.includes(name) ? flag(name) : "");
  setText("summaryRoute", tun ? "Full-device VPN" : "Proxy mode");
  setText("summaryProxy", "127.0.0.1:" + (latestStatus?.socksPort || value("-socks-port") || DEFAULT_SOCKS_PORT));
  setText("summaryTLS", selected?.sni === null || selected?.sniIsHost ? "Not used"
    : TLS_VERSIONS[value("-tls-version") || "auto"] || value("-tls-version"));
}
/* Real counters only; hidden while the VPN answers no name requests. */
function renderDnsCache() {
  const row = document.getElementById("dnsCacheRow");
  if (!row) return;
  const dns = latestStatus?.dnsCache;
  row.hidden = !dns || typeof dns !== "object";
  if (row.hidden) return;
  const rate = Number(dns.hitRate);
  const percent = Number.isFinite(rate) && dns.hitRate !== null
    ? `${Math.round(rate <= 1 ? rate * 100 : rate)}% from cache · ` : "";
  setText("dnsCacheText", `${percent}${dns.queries ?? 0} requests`);
}
function renderConnectButton(selected, tun) {
  const running = isRunning();
  setText("quickConnectText", connectLabel(selected));
  const button = $("quickConnect");
  button.classList.toggle("isRunning", running);
  button.setAttribute("aria-busy", String(!!busy));
  button.disabled = busy || connectionState === "stopping" || (running && !latestStatus);
  $("quickTun").checked = tun;
  $("quickTun").disabled = running || busy || !selected;
  setText("quickRoutingHint", running
    ? "Disconnect to change"
    : tun ? "Protects every app" : "Only apps that use the proxy");
}

function updateDashboard() {
  refreshTrust();
  const running = isRunning(), selected = shownProfile();
  const saved = TunnelNestProfileOptions.normalize(running ? lastStartedArgs : selected?.args || []);
  const tun = running && latestStatus
    ? latestStatus.tunActive === true || saved.includes("-tun")
    : (quickRoutingOverride ?? saved.includes("-tun"));
  // One hook for the colours of all parts.
  document.body.dataset.connectionState = connectionState;
  setText("libraryCount", String(savedProfiles.length));
  renderConnectButton(selected, tun);
  renderFacts(running ? latestStatus : null);
  renderDetails(selected, tun);
  renderDnsCache();
  // A screen reader hears changes of the state, not every redraw.
  const live = $("connectionLive");
  if (live.dataset.state !== connectionState) {
    live.dataset.state = connectionState;
    live.textContent = "Connection " + connectionState + ".";
  }
  renderTunnelPanel(selected, tun);
  renderEvents(latestStatus);
  renderHomeSni();
  renderServerPicker();
  renderServerCheck();
  renderConnectionLog();
}

async function copyProxyAddress() {
  try {
    await navigator.clipboard.writeText($("summaryProxy").textContent);
    showOperationMessage("Proxy address copied", "success");
  } catch {
    showOperationMessage("Could not copy from this window.", "error");
  }
}
$("copyProxy").onclick = copyProxyAddress;
