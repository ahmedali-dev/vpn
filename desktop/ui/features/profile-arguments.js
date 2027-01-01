"use strict";

/**
 * Profile argument mapping service.
 * Converts form values into canonical connection arguments and rewrites only supported share-link fields.
 */
function exportLink() {
  const link = $("link").value.trim();
  if (!vmessDirty) return link;
  const vmess = link.startsWith("vmess://"),
    url = vmess ? null : new URL(link);
  const network = vmess
    ? $("vmessNetwork").value
    : url.searchParams.get("type") || "tcp";
  const security = vmess
    ? $("vmessTLS").value
    : url.searchParams.get("security") || "";
  const fields = { host: $("wsHost").value.trim(), path: $("wsPath").value };
  if (network === "grpc") fields.serviceName = $("grpcService").value;
  if (network === "xhttp") {
    let extra = null;
    if ($("xhttpExtra").value.trim()) {
      extra = JSON.parse($("xhttpExtra").value);
      if (!extra || Array.isArray(extra) || typeof extra !== "object")
        throw new Error("XHTTP extra must be a JSON object.");
    }
    fields.mode = $("xhttpMode").value || "auto";
    fields.extra = extra;
  }
  if (security === "reality") {
    fields.spx = $("realitySpiderX").value || "/";
    fields.pbk = $("realityPublicKey")?.value.trim() || "";
    fields.sid = $("realityShortId")?.value.trim() || "";
    fields.flow = $("realityFlow")?.value.trim() || "";
  }
  if (link.startsWith("vmess://")) {
    Object.assign(fields, {
      add: $("vmessAddress").value.trim(),
      port: $("vmessPort").value,
      id: $("vmessUUID").value.trim(),
      net: $("vmessNetwork").value,
      scy: $("vmessCipher").value,
      fp: $("vmessFingerprint").value,
      alpn: $("vmessALPN").value,
      sni: $("sni").value.trim(),
      tls: $("vmessTLS").value === "tls" ? "tls" : "",
    });
  }
  return TunnelNestProfileOptions.rewriteLink(link, fields);
}
for (const id of [
  "vmessAddress",
  "vmessPort",
  "vmessUUID",
  "vmessNetwork",
  "vmessCipher",
  "vmessTLS",
  "vmessFingerprint",
  "vmessALPN",
  "wsHost",
  "wsPath",
  "grpcService",
  "xhttpMode",
  "xhttpExtra",
  "realitySpiderX",
  "realityPublicKey",
  "realityShortId",
  "realityFlow",
])
  for (const event of ["change", "input"])
    $(id).addEventListener(event, () => (vmessDirty = true));
function args() {
  const result = [
    "-mode",
    $("mode").value,
    "-socks-port",
    $("socks").value,
    "-pac-port",
    $("pac").value,
  ];
  const add = (flag, id) => {
    if ($(id).value.trim()) result.push(flag, $(id).value.trim());
  };
  if ($("mode").value === "ssh") {
    add("-H", "host");
    add("-P", "sshPort");
    add("-u", "username");
    result.push("-p", $("password").value);
    add("-S", "sshSNI");
    result.push(
      "-ssh-cert-sha256",
      $("sshPinMode").value === "manual"
        ? $("sshPin").value.trim()
        : $("sshPinMode").value,
    );
    add("-ssh-host-key", "hostKey");
    result.push(
      $("sshTOFU").checked
        ? "-ssh-trust-on-first-use"
        : "-ssh-trust-on-first-use=false",
    );
    if ($("sshIPv4Only").checked) result.push("-ssh-ipv4-only");
    add("-ssh-known-hosts", "knownHosts");
    add("-ssh-key-file", "sshKeyFile");
    if ($("sshKeyPassphrase")?.value)
      result.push("-ssh-key-passphrase", $("sshKeyPassphrase").value);
    result.push(
      "-ssh-legacy-algorithms",
      $("sshLegacyAlgorithms")?.checked === false ? "off" : "on",
    );
    add("-tls-ca", "tlsCA");
    add("-proxy", "proxy");
    add("-payload-file", "payloadFile");
    result.push("-payload-stage", $("payloadStage").value);
  } else if ($("mode").value === "wireguard") {
    result.push("-wg-config", $("wgConfig").value.trim());
    add("-wg-sni", "wgSni");
  } else {
    if (exportLink()) result.push("-v2ray-link", exportLink());
    if (sniOverride || $("sni").value.trim() !== importedSni)
      result.push("-v2ray-sni", $("sni").value.trim());
    result.push(
      "-v2ray-cert-sha256",
      $("pinMode").value === "manual"
        ? $("pin").value.trim()
        : $("pinMode").value,
    );
    add("-v2ray-binary", "corePath");
  }
  if ($("tun").checked) {
    result.push("-tun");
    add("-tun-binary", "tunPath");
  }
  return result;
}
const baseArgs = args;
args = () => {
  const result = baseArgs();
  for (const [f, id] of [
    ["-tun-address4", "tunAddress4"],
    ["-tun-address6", "tunAddress6"],
    ["-tun-stack", "tunStack"],
    ["-tun-mtu", "tunMTU"],
  ])
    if ($(id).value && !(f === "-tun-mtu" && $("mode").value === "wireguard" && $(id).value === "1500"))
      result.push(f, $(id).value.trim());
  const routing = TunnelNestProfileOptions.routeRules(
    $("routingRules").value || "",
  );
  if (routing.length) result.push("-routing-rules", JSON.stringify(routing));
  if ($("bypassLan").checked) result.push("-bypass-lan");
  if ($("mode").value === "ssh") {
    result.push("-ssh-pool-size", $("sshPoolSize").value || "2");
    if (Number($("sshWindowKib")?.value) > 0)
      result.push("-ssh-window-kib", String(Number($("sshWindowKib").value)));
    if ($("sshKeepaliveInterval")) {
      const keepalive = {
        interval: $("sshKeepaliveInterval").value || "15",
        max: $("sshKeepaliveMax").value || "5",
        inactivity: $("sshInactivityTimeout").value || "90",
      };
      const keepaliveError =
        TunnelNestProfileOptions.validateKeepalive(keepalive);
      if (keepaliveError) throw new Error(keepaliveError);
      result.push(
        "-ssh-keepalive-interval", String(Number(keepalive.interval)),
        "-ssh-keepalive-max", String(Number(keepalive.max)),
        "-ssh-inactivity-timeout", String(Number(keepalive.inactivity)),
      );
    }
    if ($("backupEndpoints")?.value.trim())
      result.push("-backup-endpoints", $("backupEndpoints").value.trim());
    if ($("socksEarlyReply")?.checked) result.push("-socks-early-reply");
    if ($("sshAlpn")?.value.trim())
      result.push("-ssh-alpn", $("sshAlpn").value.trim());
    if ($("tlsRecordFragment")?.checked) result.push("-tls-record-fragment");
  } else if ($("mode").value === "xray") {
    if ($("xrayMux")?.checked) {
      result.push("-xray-mux");
      result.push("-xray-mux-concurrency", $("xrayMuxConcurrency")?.value || "8");
    }
    if ($("xrayTcpFastOpen")?.checked) result.push("-xray-tcp-fast-open");
    if ($("xrayTcpKeepaliveInterval")?.value.trim())
      result.push(
        "-xray-tcp-keepalive-interval",
        $("xrayTcpKeepaliveInterval").value.trim(),
      );
    if ($("xrayTcpMptcp")?.checked) result.push("-xray-tcp-mptcp");
    if ($("xrayTcpCongestion")?.value)
      result.push("-xray-tcp-congestion", $("xrayTcpCongestion").value);
    for (const [flag, id] of [
      ["-xray-fragment-packets", "xrayFragmentPackets"],
      ["-xray-fragment-length", "xrayFragmentLength"],
      ["-xray-fragment-interval", "xrayFragmentInterval"],
      ["-xray-noise", "xrayNoise"],
    ])
      if ($(id)?.value.trim()) result.push(flag, $(id).value.trim());
  }
  // The DNS servers and packet size in a WireGuard file are used unless the
  // user chose others here.
  const wireguard = $("mode").value === "wireguard";
  const dns = $("tunDnsServer").value.trim() || "1.1.1.1";
  const ownDns = !wireguard || dns !== "1.1.1.1" || $("tunDnsServer2")?.value.trim() !== "9.9.9.9";
  if (ownDns) result.push("-tun-dns-server", dns);
  // Always emit the secondary (blank = explicit disable) so the
  // backend default (9.9.9.9) only applies to profiles that never
  // set it, never overrides a deliberate blank.
  if (ownDns && $("tunDnsServer2"))
    result.push("-tun-dns-server-2", $("tunDnsServer2").value.trim());
  if ($("blockDoh")?.checked) result.push("-block-doh");
  if ($("preTunKillSwitch")?.checked) result.push("-pre-tun-kill-switch");
  result.push("-health-probe-budget", $("healthProbeBudget")?.value || "5");
  result.push("-conn-idle-timeout", $("connIdleTimeout")?.value || "600");
  result.push(
    "-conn-half-close-timeout",
    $("connHalfCloseTimeout")?.value || "30",
  );
  if ($("requireExitIp")?.checked) result.push("-require-exit-ip");
  if ($("probeEndpoints")?.value.trim())
    result.push("-probe-endpoints", $("probeEndpoints").value.trim());
  if ($("mtuAutoApply")?.checked) result.push("-mtu-auto-apply");
  if ($("dnsBootstrapDoh")?.checked) result.push("-dns-bootstrap-doh");
  if ($("dnsBootstrapUrl")?.value.trim())
    result.push("-dns-bootstrap-url", $("dnsBootstrapUrl").value.trim());
  if ($("logLevel")?.value && $("logLevel").value !== "info")
    result.push("-log-level", $("logLevel").value);
  if ($("logFormat")?.value && $("logFormat").value !== "text")
    result.push("-log-format", $("logFormat").value);
  result.push("-xray-log-level", $("xrayLogLevel").value || "info");
  result.push("-health-timeout", $("healthTimeout").value || "20");
  if ($("blockQuic").checked) result.push("-block-quic");
  result.push("-tls-version", $("tlsVersion").value);
  return TunnelNestProfileOptions.merge(editorOriginalArgs, result);
};
const baseApplyArgs = applyArgs;
applyArgs = (values) => {
  baseApplyArgs(values);
  const take = (f, d) => {
    const i = values.indexOf(f);
    return i < 0 ? d : values[i + 1];
  };
  $("tunAddress4").value = take("-tun-address4", "172.30.111.1/30");
  $("tunAddress6").value = take("-tun-address6", "fdfe:dcba:9876::1/126");
  $("tunStack").value = take("-tun-stack", "auto");
  $("tunMTU").value = take("-tun-mtu", "1500");
  $("sshPoolSize").value = take("-ssh-pool-size", "2");
  if ($("sshWindowKib")) $("sshWindowKib").value = take("-ssh-window-kib", "0");
  if ($("sshKeepaliveInterval")) {
    const keepalive = TunnelNestProfileOptions.keepaliveFromArgs(values);
    $("sshKeepaliveInterval").value = keepalive.interval;
    $("sshKeepaliveMax").value = keepalive.max;
    $("sshInactivityTimeout").value = keepalive.inactivity;
    syncKeepalivePreset();
  }
  $("tunDnsServer").value = take("-tun-dns-server", "1.1.1.1");
  if ($("tunDnsServer2")) $("tunDnsServer2").value = take("-tun-dns-server-2", "9.9.9.9");
  if ($("blockDoh")) $("blockDoh").checked = values.includes("-block-doh");
  if ($("preTunKillSwitch"))
    $("preTunKillSwitch").checked = values.includes("-pre-tun-kill-switch");
  if ($("healthProbeBudget"))
    $("healthProbeBudget").value = take("-health-probe-budget", "5");
  if ($("backupEndpoints"))
    $("backupEndpoints").value = take("-backup-endpoints", "");
  if ($("socksEarlyReply"))
    $("socksEarlyReply").checked = values.includes("-socks-early-reply");
  if ($("connIdleTimeout"))
    $("connIdleTimeout").value = take("-conn-idle-timeout", "600");
  if ($("connHalfCloseTimeout"))
    $("connHalfCloseTimeout").value = take("-conn-half-close-timeout", "30");
  if ($("requireExitIp"))
    $("requireExitIp").checked = values.includes("-require-exit-ip");
  if ($("probeEndpoints"))
    $("probeEndpoints").value = take("-probe-endpoints", "");
  if ($("mtuAutoApply"))
    $("mtuAutoApply").checked = values.includes("-mtu-auto-apply");
  if ($("dnsBootstrapDoh"))
    $("dnsBootstrapDoh").checked = values.includes("-dns-bootstrap-doh");
  if ($("dnsBootstrapUrl"))
    $("dnsBootstrapUrl").value = take("-dns-bootstrap-url", "");
  if ($("logLevel")) $("logLevel").value = take("-log-level", "info");
  if ($("logFormat")) $("logFormat").value = take("-log-format", "text");
  if ($("sshAlpn")) $("sshAlpn").value = take("-ssh-alpn", "");
  if ($("tlsRecordFragment"))
    $("tlsRecordFragment").checked = values.includes("-tls-record-fragment");
  if ($("xrayMux")) $("xrayMux").checked = values.includes("-xray-mux");
  if ($("xrayMuxConcurrency"))
    $("xrayMuxConcurrency").value = take("-xray-mux-concurrency", "8");
  if ($("xrayTcpFastOpen"))
    $("xrayTcpFastOpen").checked = values.includes("-xray-tcp-fast-open");
  if ($("xrayTcpKeepaliveInterval"))
    $("xrayTcpKeepaliveInterval").value = take(
      "-xray-tcp-keepalive-interval",
      "",
    );
  if ($("xrayTcpMptcp"))
    $("xrayTcpMptcp").checked = values.includes("-xray-tcp-mptcp");
  if ($("xrayTcpCongestion"))
    $("xrayTcpCongestion").value = take("-xray-tcp-congestion", "");
  for (const [flag, id] of [
    ["-xray-fragment-packets", "xrayFragmentPackets"],
    ["-xray-fragment-length", "xrayFragmentLength"],
    ["-xray-fragment-interval", "xrayFragmentInterval"],
    ["-xray-noise", "xrayNoise"],
  ])
    if ($(id)) $(id).value = take(flag, "");
  $("xrayLogLevel").value = take("-xray-log-level", "info");
  if ($("sshKeyFile")) $("sshKeyFile").value = take("-ssh-key-file", "");
  if ($("sshKeyPassphrase"))
    $("sshKeyPassphrase").value = take("-ssh-key-passphrase", "");
  if ($("sshLegacyAlgorithms"))
    $("sshLegacyAlgorithms").checked = take("-ssh-legacy-algorithms", "on") !== "off";
  $("verifiedObservedKey").checked = false;
  refreshTrust();
  const routeIndex = values.indexOf("-routing-rules");
  $("routingRules").value =
    routeIndex >= 0
      ? TunnelNestProfileOptions.routesText(JSON.parse(values[routeIndex + 1]))
      : "";
  $("bypassLan").checked = values.includes("-bypass-lan");
  $("routingDetails").open =
    !!$("routingRules").value || $("bypassLan").checked;
  const timeoutIndex = values.indexOf("-health-timeout");
  $("healthTimeout").value =
    timeoutIndex >= 0 ? values[timeoutIndex + 1] : "20";
  $("blockQuic").checked = values.includes("-block-quic");
  const i = values.indexOf("-tls-version");
  $("tlsVersion").value = i >= 0 ? values[i + 1] || "auto" : "auto";
  if (typeof syncUsagePreset === "function") syncUsagePreset();
  refreshDropdowns();
};

/* Keepalive preset wiring: choosing a preset fills the three fields;
 * editing any field switches the preset back to Custom and shows the
 * inactivity > interval*max validation inline. */
function keepaliveFieldValues() {
  return {
    interval: $("sshKeepaliveInterval")?.value,
    max: $("sshKeepaliveMax")?.value,
    inactivity: $("sshInactivityTimeout")?.value,
  };
}
function syncKeepalivePreset() {
  const preset = $("sshKeepalivePreset");
  if (!preset) return;
  preset.value = TunnelNestProfileOptions.keepalivePresetFor(keepaliveFieldValues());
  const error = TunnelNestProfileOptions.validateKeepalive(keepaliveFieldValues());
  const box = $("sshKeepaliveError");
  if (box) { box.hidden = !error; box.textContent = error || ""; }
  for (const id of ["sshKeepaliveInterval", "sshKeepaliveMax", "sshInactivityTimeout"]) {
    const input = $(id);
    if (!input) continue;
    if (error) input.setAttribute?.("aria-invalid", "true");
    else input.removeAttribute?.("aria-invalid");
  }
  if (typeof syncUsagePreset === "function") syncUsagePreset();
  try { globalThis.TunnelNestDropdowns?.refresh?.(); } catch {}
}
{
  const preset = document.getElementById?.("sshKeepalivePreset");
  if (preset && !preset.dataset?.keepaliveWired) {
    if (preset.dataset) preset.dataset.keepaliveWired = "1";
    preset.addEventListener?.("change", () => {
      const chosen = TunnelNestProfileOptions.keepalivePresets[preset.value];
      if (!chosen) { syncKeepalivePreset(); return; }
      $("sshKeepaliveInterval").value = chosen.interval;
      $("sshKeepaliveMax").value = chosen.max;
      $("sshInactivityTimeout").value = chosen.inactivity;
      syncKeepalivePreset();
    });
    for (const id of ["sshKeepaliveInterval", "sshKeepaliveMax", "sshInactivityTimeout"])
      document.getElementById?.(id)?.addEventListener?.("input", syncKeepalivePreset);
  }
}
