# Connection recovery and stability

## What "connected" means (11.0.0)

| Shown | Evidence |
| --- | --- |
| Checking | The SSH session or core is up, nothing has been received through it yet |
| Connected | SSH answered a ping, or data arrived through the core |
| Needs attention | Checks fail while the transport may still be alive |
| Reconnecting | Three failed checks, a closed transport, or a dead core |

External cores keep running when the server is gone, so each 30s cycle looks for
evidence: received bytes prove the tunnel; an idle, verified tunnel is left alone
for two minutes; otherwise one small HTTPS request goes through the tunnel. Core
messages that the server cannot be reached trigger the check immediately.
`-idle-check off` disables the request; the state then stays "Checking" until
data arrives.

On a physical network change in SSH mode, `handover.rs` opens a verified session
on the new network and swaps it into the pool. If that takes more than 8s or
fails while the current connection still answers a ping, the connection is kept
and the move is tried again up to three times. If the connection is silent too,
or the server moved to other addresses, the normal reconnect described below
runs, with the TUN held fail-closed.

When only IPv6 addresses change and every server is reached over IPv4 (an IPv4
address, or a name that never had an IPv6 address in this session), an SSH
connection is pinged first and kept if it answers. Xray and V2Ray connections
are kept and left to the health checks.

On Linux a server name is looked up again after a network change while the TUN
stays installed: only these DNS queries, sent to the DNS servers of the physical
network, pass it. If the server has a new address, sing-box is told to let that
address pass too, through a rule-set file it reloads. The old address stays
allowed until disconnect. If the lookup fails, the cached address is used and
the lookup repeated before the next attempt.

SSH+TLS and Xray/V2Ray share the same recovery controller in proxy and full-device modes.

- The first attempt resolves upstream/proxy DNS and discovers the TLS certificate when required (45-second overall deadline), then caches the resolved endpoint, route exclusions and verified pin across reconnects. The cache is refreshed on network change (on Linux past the held TUN; elsewhere after one fail-closed attempt with the cached endpoint while the TUN is held) and in slow-retry mode without a held TUN. A cached auto pin that stops matching is discarded and rediscovered with verification against the real hostname; configured and session compatibility pins and the SSH first-use key remain fixed across retries.
- Transient failures retry with exponential delays of approximately 2, 4, 8, 16 and 30 seconds (20% jitter, capped at 30 seconds), then drop to a slow retry of about every 60 seconds indefinitely while the network is online; only disconnect or a permanent error stops the session. At least 60 seconds of connected service restores the fast budget; time spent connecting or cleaning up does not count. While known offline the session waits without spending attempts.
- Rejected SSH/proxy credentials, changed or untrusted certificates/SSH keys, missing cores, invalid TUN configuration and permanent local I/O errors stop retries. Transport timeouts and connection loss remain retryable. External cores do not expose typed remote authentication failures; their generic startup exits remain bounded by the retry budget.
- Startup still requires a successful HTTPS check. Running sessions probe every 30 seconds while healthy and every 4 seconds in suspect mode after the first failed cycle, restarting after three consecutive failed cycles (about 12 seconds to confirm a black-holed tunnel). A successful cycle clears the failure count and restores the 30-second cadence. Routine probes are a cheap HTTPS check through the tunnel plus, in TUN mode, system DNS and owned-route presence; the proxy/system exit-IP comparison runs after connect and after each reconnect only.
- Only one probe cycle runs at a time. Core/SSH liveness checks continue every second during slow probes. Cancellation aborts and joins probe tasks before networking cleanup.

Saved session logs contain stage durations, attempt durations, connected time, retry delays and recovery timing. Authenticated status and diagnostics exports include bounded recovery metadata and the last failure, with credentials redacted. Existing logging file rotation and retention apply.

## Steps 4–7

- Physical network observations run every five seconds. Linux observes main-table gateways and addresses on their interfaces; Windows observes active gateway adapters; macOS observes the default gateway/interface. Two consecutive changed observations trigger recovery, avoiding a restart for a single inconsistent snapshot. Changing TUN addresses and expiring address lifetimes do not count as physical network changes.
- A wall-clock gap longer than twenty seconds triggers wake recovery. Upstream/proxy DNS address sets are checked every minute. A complete address-set replacement triggers recovery; overlapping round-robin pools do not repeatedly restart a healthy transport. These are read-only observations: no direct Internet bypass probes are sent, and routes are never modified by the watcher.
- Network changes cancel the active attempt. In full-device mode the TUN and routes stay installed fail-closed across reconnects (backend stopped, tunnel traffic blocked rather than direct; split direct rules/LAN bypass unaffected) and are removed only on disconnect, permanent error, or when re-resolution after a network change requires it — that window is logged and never opens on Linux or when every server is given as an IP address. Recovery waits while no physical gateway is available and preserves TLS pins and session-trusted SSH identity. A permanent trust/authentication error takes precedence over a simultaneous network event. Linux requires `ip` (iproute2/iproute), included in native package dependencies. Inspection failures log a warning and retain the existing transport/health recovery policy.
- SSH timing is configurable without changing existing defaults. TCP sockets use TCP_NODELAY. Overloaded SOCKS connections are refused with an explicit log rather than silently disappearing; a rejected or timed-out forwarding channel affects that client connection rather than restarting the shared SSH transport.
- Core configurations are preflighted with `run -test -config` (Xray), `test -c` (V2Ray 5), legacy `-test -config` (V2Ray 4) or `check -c` (sing-box). Rejected configurations stop retries. Runtime core exits remain retryable and record PID, exit status and uptime; stdout/stderr continue into the saved redacted session log.
- Core and TUN readiness are bounded by a configurable deadline; core readiness is probed through its SOCKS interface, and a core that dies during startup is restarted in place (bounded), with a further bounded core-restart budget in the orchestrator that does not consume the reconnect budget. Readiness work does not block child-exit checks or cancellation. TUN readiness requires its configured IPv4 address to appear and a system IPv4 exit matching the SOCKS exit, checked after connect/reconnect. This comparison uses api4.ipify.org with a Cloudflare IPv4 trace fallback and must succeed before reporting verified full-device routing; if both services are unavailable, routing remains unverified. IPv6 and DNS leak checks remain separate platform tests.
- TUN cleanup waits briefly for its address to disappear and exports `recovery.tunCleanupVerified`. Failed cleanup verification stops automatic route reinstallation. A preexisting TUN address is rejected. This does not prove every OS firewall/policy rule was removed; compare before/after snapshots on each target OS. The app does not delete arbitrary system routes.

### Reconnect limits

`-reconnect-max-attempts N` (0 = unlimited, the default) limits the attempts.
`-reconnect-interval-ms MS` (500-600000) uses the same wait every time.
Otherwise the waits double from 2s, up to `-reconnect-max-delay-ms MS`
(2000-600000; 0 = automatic, about 60s). The app-wide values in Settings apply
unless the profile sets its own, and changing them also affects a connection
that is already running or waiting.

Every ended attempt counts, including one interrupted by a network change or a
core restart. Losing a connection that was healthy for 60 seconds restarts the
count; losing it to a network change costs no attempt. At the limit the session
stops and a held TUN is removed, so traffic uses the normal connection again. A
server that closes during key exchange always gets at least a 5s pause.

### Advanced CLI/profile options

These value options are accepted in CLI arguments and shared profiles, and preserved by the profile editor:

- `-ssh-connect-timeout 45`: transport setup seconds, range 5–300.
- `-ssh-handshake-timeout 30`: SSH key exchange and authentication seconds, range 5–300 per exchange.
- `-ssh-channel-timeout 30`: forwarding-channel open seconds, range 1–300.
- `-ssh-keepalive-interval 15`: seconds, range 0–300; zero disables keepalives.
- `-ssh-keepalive-max 5`: missed keepalive limit, range 1–10.
- `-ssh-inactivity-timeout 90`: seconds, range 0–3600; zero disables it. Nonzero values must exceed the configured keepalive window.
- `-tun-mtu 1500`: range 1280–9000. Try 1400 or 1280 only when testing demonstrates a path-MTU problem.
- `-startup-timeout 30`: core/TUN readiness seconds, range 5–180. This is separate from the transport and core schema-validation deadlines.
- `-ssh-pool-size 2`: authenticated SSH sessions in the pool, range 1–4; channels go to the least-loaded live session with failover. The pool fills lazily: the first session carries traffic while the rest open in the background.
- `-tun-dns-server 1.1.1.1`: DNS server IP reached over TCP through the tunnel in full-device mode (also pinned in generated Xray DNS).
- `-xray-log-level info`: one of `none`, `error`, `warning`, `info`, `debug`.

The TLS handshake retains its existing thirty-second deadline; TLS discovery retains its forty-five-second overall deadline. The outer TCP socket uses TCP keepalive (15s idle, 3x5s probes on Unix) in addition to SSH keepalives, SSH channel windows are sized per session (1-8 MiB, `-ssh-window-kib` to override), and SOCKS forwarding copies with 64 KiB buffers. SOCKS failures return specific reply codes (refused/unreachable/not-allowed/timeout). SSH remains TCP-only, with unsupported general UDP explicitly rejected by TUN/SOCKS policy (UDP ASSOCIATE gets reply code 7); use Xray mode for UDP.

## Step 8: validation

Automated tests cover network change debouncing, DNS rotation, preservation of identity checks, readiness delays/timeouts/cancellation, child crashes during pending probes, rejected core configurations, MTU/routing policy generation, profile option validation, and soak report calculations. Core schema/DNS tests use bundled binaries when available.

Live acceptance tests must run on Windows x64, Ubuntu 24.04 x64, Fedora 44 or 45 x64, and Arch x64. Test each of SSH proxy, SSH full-device, Xray proxy and Xray full-device. Live Windows/Linux routing and eight-hour runs have not been performed by adding the harness. Use [vpn-stability-testing.md](vpn-stability-testing.md) for the exact procedure. Endpoint failover is outside this change.

## WebSocket/UDP stream diagnostics and rolling helper logs

Helper snapshots now include a session identifier and absolute log byte cursors. Polling appends only unseen bytes, ignores stale responses from retired sessions, and reports gaps when the helper produces more data than its live buffer can retain. Older helpers use exact suffix/prefix overlap detection, including Unicode and rolling buffers. Saved session files retain the existing rotation and redaction rules.

Core WebSocket abnormal closures, connection resets, timeouts, UDP closed pipes and local client broken pipes have separate bounded counters in authenticated status/diagnostics (`transportErrors`). Three upstream stream errors within fifteen seconds request an early connectivity check, at most once every thirty seconds. Secondary local/UDP pipe errors do not independently trigger checks. A healthy check keeps the current transport alive; the dashboard still shows recent stream failures rather than hiding them behind a successful general health check. Established application streams cannot be replayed safely after a remote reset.

The profile editor's **Prefer TCP for web traffic** option (`-block-quic`) blocks only UDP destination port 443 in generated Xray and TUN policies. It is off by default. This can encourage browsers to fall back to TCP when QUIC is unreliable; it does not repair a server or reverse proxy that resets WebSocket connections, and QUIC-only applications may fail with the option enabled. General UDP in Xray remains available. DNS interception and SSH's existing TCP-only policy stay in place. Custom core configurations keep their own policy and reject this generated-config-only option.

Rebuild the app to use these changes. For the supplied VMess/WebSocket session, compare a new log with the option off and on while repeating the same activity. If resets/abnormal closures persist, correlate the original event timestamps with server/reverse-proxy logs. No server configuration or live VPN routes are changed by these client fixes or their local tests.

## Slow proxy verification

HTTPS reachability probes run concurrently, succeed as soon as either endpoint returns a successful status, and abort the remaining probe. Each endpoint has a configurable `-health-timeout` (20 seconds by default, range 5–120). The editor exposes this as **Connection check timeout (seconds)**. IPv4 exit checks use the same selected per-request timeout. Successful reachability or matching exits are still required; these changes do not bypass certificate checks or declare a failed proxy connected.

Failure messages include the endpoint, HTTP status or timeout classification, and the underlying request/SOCKS/TLS error chain. Core `[Warning]` messages remain warnings even when their package path contains `common/errors`. A timeout after successful DNS and local SOCKS startup can still require investigation of the upstream TLS/WebSocket path or server; increasing the deadline cannot repair a persistently unavailable server.

## Connection improvements (5.3.0)

Recovery and speed changes from the three-phase improvement plan.
Everything new is opt-in or behaviour-preserving unless noted.

- **Download-aware health gate.** A failed probe does not restart
  the tunnel while real download traffic is flowing (upload alone
  never counts as proof of life). Restart requires failed probes
  *and* stalled traffic, so idle blackhole detection is unchanged.
  Xray mode has no live byte counters yet (the generated config
  exposes a loopback StatsService, but the gRPC client is still
  pending), so its gate keeps the previous behaviour and the log
  says counters are unavailable rather than inventing numbers.
- **Backup endpoints** (`-backup-endpoints host[:port],...`, max
  8): rotation happens only on transport/connect failure — never
  on authentication, host-key, TLS-trust or configuration failure.
  A backup presenting a different SSH host key is refused. All
  endpoints are resolved and route-excluded up front, so rotation
  while the TUN is held fail-closed needs no re-resolution.
- **Exit IP unverified.** If the exit-IP lookup fails on both
  providers but HTTPS-through-tunnel, DNS and owned-route checks
  pass, the connection proceeds in a clearly logged unverified
  state (`exitIpVerified=false`, degraded health) instead of
  failing. A *mismatched* exit IP still always fails.
  `-require-exit-ip` restores the strict behaviour.
- **Early SOCKS reply** (`-socks-early-reply`, off by default):
  answers CONNECT before the SSH channel opens, saving a round
  trip; channel failure then surfaces as a reset instead of a
  SOCKS error code.
- **Logging.** Log records go through a bounded queue to a
  dedicated writer thread (redaction and file I/O off the
  forwarding path); overflow drops are counted in status and the
  60-second heartbeat, never blocking producers. Lines carry
  `session=`, `attempt=` and `conn=` correlation ids. Per-target
  forwarding failures are sampled WARN lines with a periodic
  top-failing-destinations summary; ERROR is reserved for tunnel
  faults and carries a stable code (`E-SSH-AUTH`, `E-TLS-TRUST`,
  `E-HOSTKEY`, `E-TRANSPORT`, `E-DNS`, `E-TUN`, `E-CORE`,
  `E-CONFIG`) plus remediation. `-log-level error|warn|info|debug`
  filters the session log; `-log-format ndjson` writes the log
  *file* as one JSON object per line (the in-app log stays text).
  The heartbeat (connected only, every 60s) reports measured
  probe RTT p50/p95, channels per pool session, real throughput
  rates, refused count, pool health and log drops — or states
  that counters are unavailable.
- **Xray options** (generated configs only, off by default;
  rejected with a custom core config): `-xray-mux` +
  `-xray-mux-concurrency`, sockopt `-xray-tcp-fast-open`,
  `-xray-tcp-keepalive-interval`, and on Linux only
  `-xray-tcp-mptcp` / `-xray-tcp-congestion bbr|cubic|reno|htcp|vegas`
  (stored and shared on other platforms, emitted only on Linux),
  plus TLS fragment (`-xray-fragment-packets/-length/-interval`)
  and noise (`-xray-noise rand:50-100:10-20`) via a freedom
  dialer. Fragment/noise are anti-DPI shaping, research-grade
  with no evasion promise; TLS verification is unchanged.
- **SSH-over-TLS shaping** (off by default, research-grade):
  `-ssh-alpn h2,http/1.1` offers ALPN (the server must support
  it or the handshake fails) and `-tls-record-fragment` splits
  the first TLS flight into small TCP writes. Verification is
  identical with or without them.
- **UDP in SSH mode** is rejected, never leaked: SOCKS UDP
  ASSOCIATE gets reply code 7 and TUN UDP is refused, so
  UDP-only applications do not work in SSH mode and QUIC falls
  back to TCP where supported. Use Xray mode for UDP. A
  UDP-over-TCP relay for SSH mode was evaluated and deferred:
  it needs a cooperating server-side relay protocol, which
  stock SSH servers do not provide; inventing a client-only
  encapsulation would not interoperate.
- **MTU suggestion.** Repeated large transfers that stall
  suggest stepping `tun-mtu` down (1500 → 1400 → 1280) in the
  log and status. The MTU is never changed silently;
  `-mtu-auto-apply` (off by default) applies the suggestion
  from the next reconnect. Active path-MTU probing is not
  portable/safe from inside a fail-closed TUN, so the
  suggestion is stall-based inference, not a measurement.
- **DNS bootstrap** (`-dns-bootstrap-doh`, off by default): if
  system resolution of the endpoint fails before connecting, a
  DNS-over-HTTPS query (`-dns-bootstrap-url`, default Cloudflare)
  is tried next, then persisted last-known-good addresses.
  Privacy tradeoff: the DoH query goes direct pre-tunnel and
  reveals the endpoint hostname to the resolver. It is only a
  fallback for endpoint resolution; in-tunnel DNS policy is
  unchanged and TLS/host-key verification still gates whatever
  answers.

## Finding the cause

After a failed health check or connection attempt, `outage.rs` tries the
internet (`1.1.1.1`, `8.8.8.8`, `9.9.9.9` and two IPv6 addresses, port 443) and
the server separately, with TCP connections that carry no data. The result is
`outage: {cause, at}` in the status, where `cause` is `internet`, `server` or
`tunnel`, or `outage: null` when the tests prove nothing.

In full-device mode the internet test carries sing-box's bypass mark, because
the TUN itself accepts every other connection, even without internet. If the
mark cannot be set, as on systems other than Linux, the internet counts as not
tested. UDP servers (Hysteria2, TUIC, mKCP) are not tested, and the check is
skipped with an upstream proxy.

## Keeping the SSH pool usable

`upkeep.rs` runs beside each SSH connection:

- **All sessions ended:** it opens a new session while the proxy, TUN and routes
  stay up, and new app connections wait. After 12 seconds or two failed logins
  the normal reconnect starts.
- **A session does not answer:** the replacement is opened first. The old session
  ends when its channels have closed, or after 120 seconds once they move less
  than 64 KiB in 30 seconds.
- **Every session carries a large transfer:** one more is opened, up to four, if
  `-ssh-pool-size` is at least 2.
- **The internet or the server is down:** no logins. Others are limited to six a
  minute for the whole session, including reconnects.

With this device's internet down, three failed checks do not restart the
connection for up to 90 seconds. TCP keepalive can still end an idle connection
after about 30 seconds without an answer.

Two slow tests cover this; run them with
`cargo test --release --lib -- --ignored large_download long_run`.
