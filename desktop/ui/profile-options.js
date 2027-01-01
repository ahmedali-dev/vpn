"use strict";
(function (root) {
  const boolFlags = new Set([
    "-tun",
    "-auto-route",
    "-ssh-trust-on-first-use",
    "-ssh-trust-on-first-use=false",
    "-ssh-ipv4-only",
    "-block-quic",
    "-block-quic=false",
    "-bypass-lan",
    "-bypass-lan=false",
    "-block-doh",
    "-block-doh=false",
    "-pre-tun-kill-switch",
    "-pre-tun-kill-switch=false",
    "-tun-mss-clamp",
    "-tun-mss-clamp=false",
    "-require-exit-ip",
    "-require-exit-ip=false",
    "-socks-early-reply",
    "-socks-early-reply=false",
    "-xray-mux",
    "-xray-mux=false",
    "-xray-tcp-fast-open",
    "-xray-tcp-fast-open=false",
    "-xray-tcp-mptcp",
    "-xray-tcp-mptcp=false",
    "-mtu-auto-apply",
    "-mtu-auto-apply=false",
    "-dns-bootstrap-doh",
    "-dns-bootstrap-doh=false",
    "-tls-record-fragment",
    "-tls-record-fragment=false",
  ]);
  function pairs(args) {
    const out = [];
    for (let i = 0; i < args.length; i++) {
      const flag = args[i];
      out.push([
        flag,
        ...(boolFlags.has(flag) || boolFlags.has(flag.split("=")[0])
          ? []
          : [args[++i] ?? ""]),
      ]);
    }
    return out;
  }
  function normalize(args) {
    return pairs(args)
      .map(([flag, ...values]) => [
        flag === "-auto-route"
          ? "-tun"
          : flag === "-auto-route=false"
            ? "-tun=false"
            : flag,
        ...values,
      ])
      .flat();
  }
  const editorFlags = new Set([
    "-ssh-trust-on-first-use",
    "-ssh-trust-on-first-use=false",
    "-ssh-ipv4-only",
    "-block-quic",
    "-block-quic=false",
    "-mode",
    "-wg-config",
    "-wg-sni",
    "-H",
    "-P",
    "-u",
    "-p",
    "-S",
    "-ssh-cert-sha256",
    "-ssh-host-key",
    "-ssh-known-hosts",
    "-tls-ca",
    "-proxy",
    "-payload-file",
    "-payload-stage",
    "-v2ray-link",
    "-v2ray-sni",
    "-v2ray-cert-sha256",
    "-socks-port",
    "-pac-port",
    "-tun",
    "-v2ray-binary",
    "-tun-binary",
    "-tls-version",
    "-health-timeout",
    "-routing-rules",
    "-bypass-lan",
    "-tun-address4",
    "-tun-address6",
    "-tun-stack",
    "-tun-mtu",
    "-ssh-pool-size",
    "-ssh-window-kib",
    "-tun-dns-server",
    "-xray-log-level",
    "-tun-dns-server-2",
    "-health-probe-budget",
    "-log-channel-events",
    "-block-doh",
    "-pre-tun-kill-switch",
    "-tun-mss-clamp",
    "-ssh-legacy-algorithms",
    "-ssh-key-file",
    "-ssh-key-passphrase",
    "-backup-endpoints",
    "-probe-endpoints",
    "-conn-idle-timeout",
    "-conn-half-close-timeout",
    "-require-exit-ip",
    "-require-exit-ip=false",
    "-socks-early-reply",
    "-socks-early-reply=false",
    "-log-level",
    "-log-format",
    "-xray-mux",
    "-xray-mux=false",
    "-xray-mux-concurrency",
    "-xray-tcp-fast-open",
    "-xray-tcp-fast-open=false",
    "-xray-tcp-keepalive-interval",
    "-xray-tcp-mptcp",
    "-xray-tcp-mptcp=false",
    "-xray-tcp-congestion",
    "-xray-fragment-packets",
    "-xray-fragment-length",
    "-xray-fragment-interval",
    "-xray-noise",
    "-ssh-alpn",
    "-tls-record-fragment",
    "-tls-record-fragment=false",
    "-dns-bootstrap-doh",
    "-dns-bootstrap-doh=false",
    "-dns-bootstrap-url",
    "-mtu-auto-apply",
    "-mtu-auto-apply=false",
    "-tls-handshake-timeout",
    "-ssh-keepalive-interval",
    "-ssh-keepalive-max",
    "-ssh-inactivity-timeout",
  ]);
  function merge(original, edited) {
    original = normalize(original);
    edited = normalize(edited);
    const oldMode = pairs(original).find((p) => p[0] === "-mode")?.[1] || "ssh";
    const newMode = pairs(edited).find((p) => p[0] === "-mode")?.[1] || "ssh";
    const keep = pairs(original).filter(
      ([flag]) =>
        !editorFlags.has(flag) &&
        !editorFlags.has(flag.split("=")[0]) &&
        !(
          oldMode !== newMode &&
          (flag.startsWith("-v2ray-") || flag.startsWith("-ssh-"))
        ),
    );
    return [...keep.flat(), ...edited];
  }
  function withRouting(original, enabled) {
    const result = pairs(normalize(original))
      .filter(([flag]) => flag.split("=")[0] !== "-tun")
      .flat();
    return enabled ? [...result, "-tun"] : result;
  }
  function withSessionTrustDefault(original) {
    const result = normalize(original),
      items = pairs(result),
      mode = items.find((p) => p[0] === "-mode")?.[1] || "ssh";
    const explicit = items.some(
      ([flag]) =>
        flag === "-ssh-trust-on-first-use" ||
        flag === "-ssh-trust-on-first-use=false",
    );
    const verified = items.some(
      ([flag, value]) =>
        (flag === "-ssh-host-key" || flag === "-ssh-known-hosts") &&
        String(value || "").trim(),
    );
    return mode === "ssh" && !explicit && !verified
      ? [...result, "-ssh-trust-on-first-use"]
      : result;
  }
  function routeRules(text) {
    const lines = text
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter((s) => s && !s.startsWith("#"));
    if (lines.length > 64) throw new Error("Use at most 64 routing rules.");
    return lines.map((line, index) => {
      const match = /^(direct|proxy|block)\s+(domain|ip|process)\s+(.+)$/.exec(
        line,
      );
      if (!match)
        throw new Error(
          "Rule " +
            (index + 1) +
            ": use direct, proxy or block; then domain, ip or process; then its value.",
        );
      return { action: match[1], kind: match[2], value: match[3] };
    });
  }
  function routesText(rules) {
    return rules.map((r) => r.action + " " + r.kind + " " + r.value).join("\n");
  }
  function rewriteLink(link, fields) {
    if (link.startsWith("vmess://")) {
      const encoded = link.slice(8).replace(/-/g, "+").replace(/_/g, "/");
      const data = JSON.parse(
        new TextDecoder().decode(
          Uint8Array.from(atob(encoded), (c) => c.charCodeAt(0)),
        ),
      );
      Object.assign(data, fields);
      return (
        "vmess://" +
        btoa(
          Array.from(new TextEncoder().encode(JSON.stringify(data)), (b) =>
            String.fromCharCode(b),
          ).join(""),
        )
      );
    }
    const url = new URL(link);
    if (!["vless:", "trojan:"].includes(url.protocol)) return link;
    for (const [key, value] of Object.entries(fields)) {
      if (
        !["host", "path", "serviceName", "mode", "extra", "spx", "pbk", "sid", "flow", "fp"].includes(key)
      )
        continue;
      if (value === "" || value === null) url.searchParams.delete(key);
      else
        url.searchParams.set(
          key,
          typeof value === "object" ? JSON.stringify(value) : value,
        );
    }
    return url.toString();
  }

  /* SSH keepalive presets (Phase 1): interval seconds between keepalive
   * probes, max unanswered probes before the session is declared dead,
   * and the inactivity timeout that drops a silent session. Inactivity
   * must exceed interval*max or idle sessions die before keepalive
   * failure detection can run. */
  const keepalivePresets = {
    balanced: { interval: 15, max: 5, inactivity: 90 },
    aggressive: { interval: 10, max: 3, inactivity: 45 },
    battery: { interval: 30, max: 4, inactivity: 180 },
  };
  function keepalivePresetFor(values) {
    const v = {
      interval: Number(values?.interval),
      max: Number(values?.max),
      inactivity: Number(values?.inactivity),
    };
    for (const [name, preset] of Object.entries(keepalivePresets))
      if (preset.interval === v.interval && preset.max === v.max &&
          preset.inactivity === v.inactivity)
        return name;
    return "custom";
  }
  function validateKeepalive(values) {
    const interval = Number(values?.interval),
      max = Number(values?.max),
      inactivity = Number(values?.inactivity);
    if (!Number.isInteger(interval) || interval < 1 || interval > 3600)
      return "Keepalive interval must be a whole number of seconds between 1 and 3600.";
    if (!Number.isInteger(max) || max < 1 || max > 100)
      return "Max missed keepalives must be a whole number between 1 and 100.";
    if (!Number.isInteger(inactivity) || inactivity < 1 || inactivity > 86400)
      return "SSH inactivity timeout must be a whole number of seconds between 1 and 86400.";
    if (inactivity <= interval * max)
      return `SSH inactivity timeout (${inactivity}s) must be greater than keepalive interval × max missed keepalives (${interval} × ${max} = ${interval * max}s), otherwise idle sessions are dropped before keepalive failure is detected.`;
    return null;
  }
  function keepaliveFromArgs(args) {
    const take = (flag, fallback) => {
      const i = (args || []).indexOf(flag);
      return i >= 0 && args[i + 1] !== undefined ? args[i + 1] : fallback;
    };
    const d = keepalivePresets.balanced;
    return {
      interval: take("-ssh-keepalive-interval", String(d.interval)),
      max: take("-ssh-keepalive-max", String(d.max)),
      inactivity: take("-ssh-inactivity-timeout", String(d.inactivity)),
    };
  }
  const api = {
    normalize,
    merge,
    withRouting,
    withSessionTrustDefault,
    routeRules,
    routesText,
    keepalivePresets,
    keepalivePresetFor,
    validateKeepalive,
    keepaliveFromArgs,
    rewriteLink,
  };
  if (typeof module === "object") module.exports = api;
  else root.TunnelNestProfileOptions = api;
})(typeof globalThis === "object" ? globalThis : this);
