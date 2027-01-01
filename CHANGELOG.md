# Changelog

All notable changes to TunnelNest. Versions follow `docs/RELEASE.md`
(stable `X.Y.Z`, beta `X.Y.Z-beta.N`).

## 12.1.11 — New colors for the Ocean theme

- Ocean is deep blue with aqua. The pink of the SNI box, the graph card and the
  log card is gone, in light and dark mode.
- The graph card and the log card have no glow any more, only the border.

## 12.1.10 — Connection log under the graph

- The connection log is a part of the main screen, under the graph, and no
  longer a floating window. × or Ctrl+L hides it, and that is remembered.
- The graph card and the log card look like the SNI host box, with a glow.
- The server window (Ctrl+Shift+S) shows the names again when the sidebar is
  minimized.

## 12.1.9 — WireGuard downloads continue sooner after a cut

- When a running WireGuard download goes silent, TunnelNest sends one small
  question a second through the tunnel until data returns. The server learns a
  changed address at once. After a 5 second cut the download went on after
  6.4 seconds instead of 25.6.

## 12.1.8 — Your wait is used, SNI host in the connect card

- "Always the same" wait is used exactly. Before, a server that refused the
  login got at least 5 seconds, whatever was set.
- The SNI host is part of the connect card; the events use the full width.
- Questions (change server, discard changes, forget a key) appear in the look of
  the app instead of a system window.

## 12.1.7 — Graph over the full width

- In wide windows the speed graph fills the whole width; the SNI host and the
  events are below it.
- The sidebar can be minimized to a strip of icons (button beside the name, or
  Ctrl+B) and stays that way after a restart.
- Ctrl+S opens the settings; the server window is now Ctrl+Shift+S. Search,
  theme and notifications are at the bottom of the sidebar.
- Dark mode: softer cards with a light gradient and a clearer thin border on a
  calmer page.

## 12.1.6 — New logo, server window, clearer events

- New logo: two tunnel arches around a point, in the app, its icons and
  notifications.
- Ctrl+S opens all servers in a small window to choose, edit or delete one.
  Ctrl+L opens and closes the connection log. Both work in every keyboard layout.
- Events: a cut, its reason, the failed tries and the return are one line
  ("Back after 45 s"). The newest is large, and Problems shows only problems.
- "Top of the graph" has a row of its own over the full width.

## 12.1.5 — Faster reconnect, new events list

- When a dead line was full of unsent data, saying goodbye to the old SSH logins
  could hold up the reconnect (21 seconds in one log). It now takes at most half
  a second.
- The app remembers that a server has no IPv6 until it is closed, instead of
  learning it again from failing connections after every reconnect.
- When a server ends the login before it starts, the log shows what the server
  said.
- The top of the graph fills the whole width; events are a timeline with the
  reason in a second line; the small connection log has a Copy button.

## 12.1.4 — Shorter log

- A website that the SSH server cannot reach is logged now and then instead of up
  to three lines for every try.

## 12.1.3 — Servers that limit logins

- During large downloads the app opens one more SSH login. Some servers allow
  only two and end all of them, which cut every connection once a minute. The app
  now notices this the first time, goes back to the configured number and opens
  no extra login there again until it is closed.

## 12.1.2 — Automatic without the real name, servers without IPv6

- **Automatic** certificate verification sends only the SNI host. Before, it also
  connected once with the server's real name, which some networks block. The
  certificate must still be trusted and valid for the real name.
- SSH servers without IPv6 are noticed after two addresses fail. Websites that
  apps open over IPv6 then go through their names, over IPv4, instead of failing
  again and again. "IPv4 compatibility" still does this from the start.

## 12.1.1 — Compatibility by default, WebSocket fix

- New servers start with "Compatibility · accept unverified certificate". It
  sends only the SNI host; Automatic also sends the server's real name, which some
  networks block. The certificate is then not verified, so someone who controls
  the network could pose as the server. Saved servers keep their choice.
- Servers that have no such choice (no TLS, REALITY, Hysteria2, TUIC) keep their
  own checks.
- WebSocket and HTTP Upgrade servers whose link lists "h2" connect again. The app
  offered HTTP/2, which cannot carry a WebSocket.

## 12.1.0 — SNI host for WireGuard

- WireGuard servers have the SNI box too. WireGuard sends no website name, so the
  app sends a small greeting with your SNI host just before every handshake. The
  server ignores it and needs no change. Empty means that nothing extra is sent.

## 12.0.2 — Dock and sidebar

- Small windows: Home, Servers, Logs and Settings are in a dock at the bottom
  instead of a bar at the top.
- The sidebar fits every window height. Only the server list scrolls; "Add a
  server" and the buttons below it stay in view.

## 12.0.1 — Messages, editing and servers without TLS

- Messages appear in the corner instead of at the top of the page, and go away by
  themselves. The request for the system password no longer stays after
  connecting.
- Edit a server directly from the main screen: in the list at the side, or next to
  the server menu in narrow windows.
- WireGuard servers without IPv6: apps are given IPv4 addresses only. Before, each
  app first tried IPv6, failed, and filled the log with errors.
- Servers without TLS: the coloured box now shows and changes the WebSocket host,
  which is the name the network sees there. An SNI host has no effect on them.

## 12.0.0 — New main screen, WireGuard and backup servers

New main screen
- The connection, servers, live graph, SNI host, figures and events are on one
  screen. In a narrow window the server list becomes a menu.
- **SNI host** has its own box with a border and colour used nowhere else, a
  Paste button, a check while typing and the names used before. It can be changed
  on the main screen; pasted addresses become plain names. Servers that use no SNI
  say so instead.
- The graph shows download and upload together over the last 90 seconds.
- Events explain in plain words what happened and why, also after the window was
  closed.
- Adding a server shows only what is needed to connect. Everything else is under
  Security and Advanced.
- The connection log no longer opens by itself. Use "Open the log".

New
- **WireGuard**: import a `.conf` file, a QR image, a link or text. IPv4, IPv6,
  several peers and pre-shared keys are supported. Commands in a file are refused.
- **Backup servers**: when a server stays down, another saved server of the same
  group continues. The screen shows which one is in use. A refused login or a
  changed server key never leads to a change of server.
- **Test servers** signs in to every saved server and shows its delay, refused
  logins and, if wanted, the speed.
- **When the limit is reached**: return to the normal connection, or keep traffic
  blocked until you decide (full-device VPN).

Fixes
- A networking core could stay behind when TunnelNest closed at the very moment
  the core was being released.
- Changing the server while full-device VPN is on keeps it on, also if it was
  switched on for that session only.

Under the hood
- The engine is divided into `domain`, `features`, `infrastructure` and
  `interfaces`. Tests keep the rules free of network and storage code.
- Every event, state and retry decision comes from the engine; the window no
  longer changes servers itself.

Upgrading from 11.x keeps servers, settings and trusted keys. The database format
is unchanged, so 11.1.0 can still open it; it cannot connect WireGuard servers.

## 11.1.0 — Downloads survive short problems (SSH)

Stable connections
- A replaced SSH session stays open for as long as a transfer runs on it. It
  used to be closed after 120 seconds, which cut large downloads.
- When every SSH session ends, a new one is opened while the local proxy, TUN and
  routes stay up. Apps that connect meanwhile wait instead of being refused. A
  full reconnect follows only if that fails, after at most 12 seconds.
- A late timeout of a replaced session is no longer held against the session that
  took its place. This made TunnelNest replace good sessions again and again.
- A session suspected of being slow is pinged first. It is replaced only if it
  does not answer, because often only the destination was slow.
- No new sessions are opened while the internet or the server is down. While this
  device has no internet, open connections are kept for up to 90 seconds (also
  for Xray).
- Background logins are limited to six a minute for each connection, because some
  servers refuse quick repeated logins.
- While every session carries a large transfer, one more is opened for other
  connections, up to four. A server that refuses is not asked again.

Fixes
- The upload part of the health check measures the time since the last check, not
  since the last failed one.

Logs
- App connections that fail during an SSH interruption become one line.

## 11.0.4 — Says whether the internet or the server is down

Connection problems
- After a failed check or connection attempt, TunnelNest tests the internet and
  the server separately and names the part that does not work: "No internet",
  "Server not answering" or "No data through the VPN". Without a clear result
  the general message stays.
- The test runs outside the tunnel, only while there is a problem: bare TCP
  connections without data to the server and to public DNS services
  (Cloudflare, Google, Quad9). It is skipped with an upstream proxy, and never
  decides whether to reconnect.

Logs
- App connections that time out while the server is unreachable become one line
  with a count and the time span. Show details still lists each of them.

## 11.0.3 — Starts without a tray library

Fixes
- TunnelNest closed at start on Linux systems without an AppIndicator library.
  It now runs without a tray icon there. The DEB and RPM packages recommend
  the library, so a normal install gets the icon.
- The window can be as narrow as 360 pixels. It insisted on 820, so a tiling
  window manager cut off the right side instead of the layout adapting.

## 11.0.2 — A clearer Connection activity window

Design
- Expanded, the log has aligned time, level, source and message columns, a
  heading per attempt, and coloured edges for warnings and errors. The server,
  time connected, data used, delay and last check are shown above it.
- It can be expanded while connecting, reconnecting or after a failure, not
  only once connected. Esc returns to the small panel before closing it.
- Each level filter shows its number of lines.
- The small panel keeps only what helps at a glance, leaving more room for
  lines, and opens at the newest one.

Logs
- Scrolling up pauses auto-scroll; Jump to latest, or the end, resumes it.
- Connections cut together by the server or network become one line with a
  count instead of a warning for each.
- Notices that Xray prints as warnings at every start are routine output, and
  its second timestamp is no longer shown.

## 11.0.1 — Reconnect settings that stick, readable logs

Fixes
- Settings were not saved for anyone using a colour theme other than the
  default: the refused theme stopped every later save, while the window still
  said "Saved". Each change is now sent on its own, and a failed save is shown.
- The reconnect limit also counts attempts ended by a network change or a core
  restart, so neither can keep a limited connection retrying forever.
- A fixed wait no longer grows when a server refuses new connections; it is
  only raised to the 5-second minimum.
- A server port that does not use TLS is named as such instead of being
  reported as a certificate problem.
- The saved-log timeline no longer shows failures and disconnects as
  "Connected".

Reconnecting
- Settings use seconds and a Save button, with a sentence that says what will
  happen. Choose the same wait every time, or longer waits up to a maximum
  (`-reconnect-max-delay-ms`).
- Changes apply to the current connection at once, also during a wait.
- The status panel shows the attempt, a countdown with progress, Retry now and
  Stop reconnecting. After the limit it says whether the VPN still protects
  this device.

Logs
- Routine core output is hidden unless Show details is on; repeated failures
  become one line with a count, a plain reason and what to do.
- Lines from the administrator helper keep their own time and level instead of
  being wrapped in a second header.

Design
- Settings are grouped into Connection, Appearance, Notifications, Shortcuts,
  and Logs and support.

## 11.0.0 — Safer network changes, steadier tunnel, Hysteria2 and TUIC

Fixed
- A paused download no longer freezes every other connection on its SSH
  session, health ping included (russh 0.66.1 -> 0.67.1, which credits the
  receive window only when the application reads).
- Xray: downloads that end by closing the connection no longer hang at 100%
  for the half-close time (30s by default). `uplinkOnly` is now 1s.
- DNS: a SERVFAIL is never cached and never replaces a good cached answer.
- A dead server behind Xray is detected. A core that merely runs is shown as
  "Checking"; green needs data received through the tunnel. With no evidence,
  one small HTTPS request goes through the tunnel (`-idle-check off` disables
  it). Measured with a killed server: reconnect started after 10-22s.
- The proxy address shown for imported links matched the editor default (1082)
  instead of the port in use (1080).
- Quitting after disconnecting could panic by joining a session twice.
- Full-device mode: a network change removed the TUN until the reconnect
  finished, so traffic could leave outside the tunnel. The TUN now stays and
  blocks traffic, also when the server is an IP address and retries fail.
- Linux: a server given by name is looked up again with the TUN in place, and a
  changed server address no longer needs the TUN to be removed.
- A new IPv6 address no longer interrupts a tunnel whose server is reached over
  IPv4, also when it is given by name: the connection is kept while it works.
- A failed move to a new network keeps a connection that still works and tries
  again, instead of reconnecting.

Faster
- SSH receive window sized per connection from the round trip and the best
  speed seen (1-8 MiB, was a fixed 8 MiB): much less delay while downloading.
  `-ssh-window-kib` overrides it.
- New connections avoid a session that carries a large download.
- DNS lookups reuse resolver connections, identical lookups are sent once, and
  the second resolver starts at once when the first one fails.

New
- Hysteria2 and TUIC links (`hysteria2://`, `hy2://`, `tuic://`) through the
  bundled sing-box, UDP included. Certificates are always verified; port
  hopping and certificate pins are rejected with a named error.
- Live byte counters for Xray (gRPC StatsService) and sing-box.
- Network changes in SSH mode: a new session is opened and swapped in while
  the proxy port, TUN and routes stay up; full reconnect remains the fallback.
- First-use SSH keys are remembered between sessions; a different key is
  refused until the user confirms that the server was replaced.
- Test connection in the editor: a real sign-in for SSH, a reachability check
  for other protocols (UDP version negotiation for Hysteria2/TUIC).

Design
- Settings: maximum reconnect attempts and a fixed reconnect interval (ms).
- Animated sidebar icon.
- Status panel: one state, a plain sentence and at most one next step; live
  speed with graph, delay, exit address and last verified time; connection
  steps that show where a failure happened; countdown and Retry now.
- Profile rows are shorter, with a menu for rare actions and one-click Switch.
- Editor split into Basic, Security and Advanced, with presets for everyday
  use, gaming and calls, large downloads and unstable networks.
- Small windows (900px and below) hide the sidebar; a menu button in the
  header slides it in.
- Tray: state-coloured icon, Connect/Disconnect and recent profiles.
- Notifications default to lost, restored and action needed.
- Text of at least 12px, 44px touch targets in narrow windows, high-contrast
  and forced-colour support, right-to-left layout.

Tests
- Fault tests: stalled reader, silent black hole, network change.
- The rendered UI gate covers every state in light/dark, wide/narrow and both
  reading directions.

Packages
- Linux x64 only (Ubuntu 24.04, Fedora 44 and 45); no ARM64 package in this
  release.

Not verified on devices: Windows, macOS, live full-device routing and long
soak runs still need `docs/PLATFORM-ACCEPTANCE.md`.

## 10.0.0 — Faster connect, simpler add, new design

- Design rebuilt: eight layered stylesheets replaced by five small ones (tokens, base, shell, dashboard, dialogs) with a new look. The status panel changes colour with the connection state and shows a device-to-server route line.
- Design polish: larger route diagram and centred status, wide windows list profiles as rows with one highlighted Connect button, calmer header and filters.
- Server status: "Check servers" shows each server as online (with response time) or unreachable. It runs only when pressed and never delays connecting.
- The connection log opens again when you connect, docked in a corner; Expand enlarges it.
- Connection timer, and a button to copy the local proxy address.
- Releases are built for Ubuntu and Fedora only.
- Fix: on narrow windows the sidebar opens as a drawer; the DNS cache
  panel no longer overlaps the profile list; the sidebar stays in place
  while scrolling.
- Fix: opening the sidebar no longer collapses the page into a narrow
  strip; on narrow screens it stays an icon rail.
- Fix: connecting no longer shifts the layout, and the activity log no
  longer opens over the app by itself (use the log button).
- SSH mode pings your own server even with connection tests off, so a
  silently dead link reconnects sooner (52s vs 81s in a local test).
- Connection tests are off by default: no HTTPS, exit-IP or DNS
  tests before "connected", and no periodic network probes after.
  Dead links are caught by SSH keepalive, core process exit, route
  checks (TUN) and network-change detection. TLS, certificate-pin
  and SSH host-key verification are unchanged.
  `-require-exit-ip` ("Strict connection tests") restores the tests.
- Trade-offs: "connected" no longer proves traffic flows; a dead
  Xray server is not detected while the core keeps running; a
  silent SSH black hole takes about the keepalive window (90s on
  Balanced) to be noticed.
- Removed latency measurement, benchmark, best-server and profile
  diagnostics from the UI (backend endpoints remain, unused).
- One "Add connection" dialog for links, share codes, files and QR;
  shorter SSH/V2Ray editor with advanced options collapsed.
- Logs: search box, component tags, local time, less noise.

## 5.5.1 — Xray flat config + core pin bumps (v8.9.9)

- Xray-core pin v26.11.9 -> v26.12.22 and sing-box pin
  v1.14.9 -> v1.14.11 in `scripts/core-pins.json`, all ten
  per-asset SHA-256 digests refreshed from the pinned GitHub
  releases; linux-x64 assets downloaded and digest-verified.
- Generated Xray config migrated to the flat outbound format
  v26.12.22 requires: VMess/VLESS `settings.vnext[]` and
  Trojan/Shadowsocks `settings.servers[]` (both removed
  upstream) become address/port/credentials directly in
  `settings`. Mux moved from outbound `mux` (now ignored) to
  `settings.multiplex.maxInnerConns`; freedom `noise` became
  `noises`. Behaviour and security unchanged.
- DNS servers are explicit objects with `timeoutMs: 4000`.
  Upstream regression #7739 (implicit localhost DNS client
  failing immediately) only affects configs with no explicit
  servers, which TunnelNest never generated; the explicit
  timeout pins the core default regardless.
- Note: a user-supplied custom Xray configuration written in
  the old nested format will be rejected by the new core;
  migrate it to flat settings. Blackhole/fragment outbounds
  are deprecated upstream (warning only) and still work.
- Verified with the real pinned cores: generated VMess, VLESS,
  VLESS+REALITY, Trojan, Shadowsocks and mux/noise/block
  configs pass `xray run -test` on 26.12.22 (the old nested
  config fails with the upstream removal error), and the
  generated TUN config runs under sing-box 1.14.11.

## 5.5.0 — Warp-inspired modern redesign (v8.9.8)

- Full UI redesign in Warp terminal's design language (original
  implementation, no copied assets/branding): dark-first charcoal
  glass surfaces, block-based layout, slim sidebar (Tunnel /
  Profiles / Logs / Settings, collapsible, hover-expand), hairline
  borders, crisp type, bottom status bar with real state/profile/
  proxy/TUN only. New `warp.css` layer loaded last, zero
  important-flags; the two console.css flags that hid the sidebar
  on small screens were removed (budget 85 -> 83). Emerald/Ocean/
  Sunset + custom themes and light/dark keep working; theme accent
  drives the Warp surfaces.
- Command palette: Ctrl/Cmd+K (or the header search field) with
  fuzzy search over real actions only — connect/disconnect, TUN
  toggle, switch profile, logs, settings, theme, benchmark,
  best-server, support-bundle preview, add/import, search,
  updates. Arrow keys + Enter + Esc, aria listbox/combobox.
  Existing C / / T / ? shortcuts unchanged.
- Connection log is now Warp-style blocks: one card per line with
  timestamp, level chip, text and a per-line copy button; level
  filter chips and copy-all unchanged.
- UX fixes found in the deep audit: benchmark panel is reachable
  before connecting (it was hidden with the quality panel),
  toasts move bottom-right, hover lift / press / focus-ring
  micro-interactions, state-coloured connect control
  (green/amber/red), reduced-motion respected, responsive
  1920-320px with no horizontal overflow, sidebar present at
  every width.
- No behaviour/security changes: same handlers, same backend,
  TLS/host-key/credential rules, session-only handling and
  DNS-through-tunnel unchanged. Offline, strict CSP, no external
  fonts/scripts.

## 5.4.2 — TUN DNS FATAL, second fix (v8.9.7)

- 5.4.1's fix was insufficient: the user's Mac still FATALed on
  every TUN attempt with the identical sing-box error ("detour
  to an empty direct outbound makes no sense"), even though the
  same generated config starts under Linux sing-box 1.14.9 in
  the sandbox (reproduced both ways: detour-to-empty-direct
  FATALs, 5.4.1 config starts). The DNS dialer is now pinned
  explicitly: a dedicated non-empty `loopback` direct outbound
  (`bind_interface` lo0 on macOS / lo on Linux, `connect_timeout`
  5s), the DNS server detours to it, and the 127.0.0.1/32 route
  rule points at it. The generic `direct` outbound (LAN bypass /
  user rules) is unchanged and no longer referenced by DNS.
  DNS still only reaches the loopback forwarder, which races
  resolvers through the tunnel; never the local resolver.
- TUN startup now logs the generated sing-box config SHA-256
  (first 12 hex), DNS servers and outbound tags, so a live log
  proves exactly which config ran.
- The SING_BOX_BIN-gated test now also RUNS sing-box briefly on
  the generated macOS/Linux configs (TUN inbound swapped for a
  loopback SOCKS inbound; dns/outbounds/route identical), not
  only `check`, which passes the broken config.

## 5.4.1 — TUN DNS FATAL + macOS warning fix (v8.9.6)

- TUN DNS: the loopback DNS forwarder server no longer sets
  `"detour": "direct"`. sing-box 1.14 FATALs on detour to an
  empty direct outbound ("detour to an empty direct outbound
  makes no sense", live Mac log on 5.4.0, every TUN attempt
  failed). Without detour the default dialer connects to
  127.0.0.1 directly, and an explicit `127.0.0.1/32 -> direct`
  route rule (after the port-53 hijack) keeps loopback out of
  the TUN/proxy. The forwarder still races resolvers through
  the tunnel; queries never touch the local resolver. A
  `SING_BOX_BIN`-gated test now runs the real sing-box
  `check` on generated macOS/Linux configs.
- "last TUN core output" lines are deduped and drained, so a
  repeated core FATAL is printed once, not on every attempt.

- `TunExclusions::owned_devices` in
  `src/infrastructure/network.rs` is now gated
  `#[cfg(any(target_os = "linux", test))]`, matching its only
  caller `linux_proc_snapshot`. On macOS/Windows the method was
  dead and produced a `dead_code` warning; Linux behaviour is
  unchanged. No other ungated platform-specific helpers were
  found in the module.

## 5.4.0 — Stability, speed, logs and design plan (v8.9.5)

Implements the uploaded Desktop Stability/Speed/Logs/Design plan
on 5.3.4. Partial/deferred items are named at the end.

- Keepalive presets in the profile editor: Balanced 15s x5 /
  inactivity 90s (default), Aggressive 10s x3 / 45s,
  Battery-saver 30s x4 / 180s, plus Custom. Validation keeps
  inactivity greater than the keepalive window.
- One socket layer: TCP keepalive (15s idle, 5s probes, 3
  retries) now uses socket2 on Linux/macOS/Windows; the unsafe
  libc setsockopt block is gone.
- Proactive suspect-session replacement: a pool session marked
  suspect (channel-open timeout) is replaced in the background
  — replacement opens first, new channels move to it, the old
  session disconnects only after its channels drain (120s
  grace). Works at pool size 1.
- Backup endpoints are ordered by stored per-endpoint latency
  (primary stays first; unknown endpoints keep configured
  order). Latency is recorded after a verified connection;
  keys are hashed so hostnames are not stored in plaintext.
- CPU-aware SSH cipher order: AES-GCM first with hardware AES,
  ChaCha20-Poly1305 first without; legacy fallbacks unchanged;
  SSH compression explicitly off.
- Built-in benchmark (no prior user speed test existed):
  repeated RTT probes with p50/p95/jitter/loss, download/upload
  through SOCKS when connected and a URL is supplied, p50 saved
  via record_latency, shown on the dashboard. Best-server
  benchmarks a group and ranks it; it never switches a live
  session — Connect on the winner is a manual click.
- DNS forwarder cache statistics on the dashboard (queries,
  hits, hit rate, stale answers, SERVFAIL) from real counters.
- Support bundle: preview builds a double-redacted zip (manual
  zip writer over flate2; the zip crate is not vendored) of
  recent logs, diagnostics and recovery metadata, capped at
  about 10 MiB, never including the profile database. Files
  and sizes are listed and each redacted file can be opened
  before anything leaves the device. Upload is explicit-click
  only to a user HTTPS endpoint (http only for localhost
  tests), token in the OS keyring and never logged, via-tunnel
  or direct with queued retry when direct is blocked by the
  fail-closed TUN. A unit test proves planted secrets never
  appear in bundle bytes.
- Saved-logs session timeline grouped by session/attempt with
  durations; raw view kept. Log retention settings (file size
  and count, defaults 2 MiB x 20).
- Design: tokens.css variables loaded first, three built-in
  themes (accent/radius/density/font scale/light-dark) with
  JSON import/export in Settings, custom themes load without
  code changes. CSS !important reduced 91 -> 56 and the budget
  lowered; the six layers are not yet merged into one
  theme.css, so zero !important remains future work.
- Tuning experiments recorded in
  docs/tuning-experiments-5.4.0.md (loopback pool 1-4). No
  default changed: pool 3 was about 12% faster in one loopback
  run, inside noise and server session limits matter more.
- Deferred: QUIC/Hysteria2/TUIC profile type (needs server
  support; optional and last in the plan), 8-hour soak and
  fault-lab acceptance, live Windows/macOS/Arch acceptance.

## 5.3.4 — DNS + slow-server resilience (v8.9.4)

Live Linux log (2026-12-18 18:40-18:45 +03, attempts 14-16,
server 141.11.5.132): the server/link itself was severely
degraded — TCP connect 3.3-4.2s, TLS handshake 8.4-13.4s,
SSH kex 5.6-8.1s, auth 4.8-11s, transport ready 22-36s per
session, throughput ~3 KiB/s. No client change fixes that
server; this release makes TunnelNest degrade gracefully on
such a link instead of restart-looping, hanging DNS for 10s
per query, and flooding the log.

- DNS resilience by default: `tun-dns-server-2` now defaults
  to 9.9.9.9 when never configured (explicit value kept;
  explicit blank disables). sing-box has no DNS failover
  (`dns.final` is a default, not a fallback), so TunnelNest
  runs a loopback DNS forwarder: sing-box points at it, and
  it races both resolvers *through the tunnel SOCKS proxy*
  (secondary staggered 800ms, 4s total budget vs sing-box's
  10s), caches answers (TTL clamped 5-300s), serves stale
  answers up to 10 min past expiry when both resolvers fail,
  and returns fast SERVFAIL instead of a 10s hang — including
  during the fail-closed TUN hold, so apps fail fast rather
  than stall. DNS never falls back to a local/direct
  resolver. Xray mode lists both resolvers in its DNS config.
  If the forwarder cannot start, sing-box falls back to the
  primary resolver through the tunnel (logged).
- Health gate: HTTPS/DNS-leg probe failure while SSH
  liveness answers is now *degraded*, not a restart reason
  (suspect cycles confirm liveness before counting; routing
  and core failures are never excused by liveness). Bounded:
  after 5 minutes continuously degraded, failures count
  toward restart again and endpoint failover is allowed even
  after a long session, with a clear escalation log.
  Liveness failure + stalled traffic still restarts
  (black-hole detection preserved).
- Probe cycle classification: a slow DNS/routes leg no longer
  discards a completed HTTPS success as a 5s-budget tunnel
  failure; outcomes name the failed/timed-out leg
  (https vs dns vs routes).
- Slow-handshake budgets: new `-tls-handshake-timeout`
  (default 15s, range 5-60) caps the TLS handshake;
  `ssh-handshake-timeout` default 30s -> 20s for kex and
  auth. Both exceed the log's successful-but-slow values
  (TLS 13.4s, kex 8.1s, auth 11s) so slow-but-working links
  still connect, while a stalled stage fails the attempt in
  bounded time for retry/backup failover. Stages beyond
  healthy thresholds log `server very slow: stage X took Ys`
  plus a once-per-session suggestion to configure backup
  endpoints or switch server/profile.
- Log sampling: sing-box DNS exchange-failed and
  proxy-connection-refused ERRORs and SOCKS
  client-closed-during-handshake WARNs are counted/sampled
  (summary at 1, 100, 200, ...); core-log tail retains the
  lines. Tunnel-level fatal errors are never sampled.

## 5.3.3 — Speed-test upload fix (v8.9.3)

Live Linux log (2026-12-18, v8.9.2): speed-test download at
~3050 KiB/s, probe failure under load correctly suppressed,
health recovered — then the tunnel reconnected during the
speed test, presumably in the upload phase (log ended before
the reconnect line). Root cause: since 5.3.0 only download
bytes prove liveness (upload is counted on local socket read
and flows into a black hole), so during a saturating upload —
download ~0, HTTPS probe queued behind bulk data — three
probe failures counted as "traffic stalled" and restarted a
healthy tunnel. Symmetric to the original large-download bug.

- Upload saturation + failed probe now triggers an independent
  SSH-liveness confirmation: keepalive global request,
  least-loaded session first, first reply wins, 3s deadline.
  Reply received: failure suppressed, health degraded, log
  `probe failed under upload load ... SSH liveness confirmed,
  not counting toward restart`. No reply: failure counts,
  log `upload flowing but SSH liveness failed; counting
  toward restart (possible black hole)` — black-hole
  detection during uploads is preserved; upload bytes alone
  still never suppress anything.
- SSH ping returns on the first session reply instead of
  waiting for every session: one upload-saturated session
  (ping queued behind channel data in russh's FIFO sender
  queue) no longer delays a healthy verdict to the full
  probe budget.
- Download-load suppression and idle/stalled detection are
  unchanged. Xray mode unchanged (no SSH liveness channel).

## 5.3.2 — IPv6 route-flap fix (v8.9.2)

Live Linux log (2026-12-18, v8.9.1): the TUN self-trigger loop
is fixed — connected 148s at ~2.8 MiB/s, heartbeat pool 2/2,
load-aware gate suppressing probe failures under load. Remaining
teardown: the only identity element removed was the IPv6 default
route via wlp1s0 (RA/strict_route/NetworkManager flap); the IPv4
default/gateway/addresses carrying the IPv4 SSH transport were
unchanged, yet the tunnel was torn down, and fired again 3s later
when the v6 default reappeared, aborting the next attempt mid-TLS.

- Network changes are classified major/minor. Minor — baseline
  updated, logged, no teardown: IPv6 default route
  add/remove/nexthop change alone (only when every transport
  endpoint — server, backups, upstream proxy — is an IPv4
  literal; IPv6/hostname endpoints keep it major), loopback
  elements (also excluded from the Linux identity at parse time),
  link-local address churn alone. Major unchanged: online loss,
  IPv4 default device/gateway, physical v4/global-v6 address
  change, real Wi-Fi switch/roam.
- Minor log line: `Minor network change ignored (IPv6 default
  route flap; IPv4 transport unchanged): [old] -> [new]`.
- Heartbeat probeRtt now samples only the tunnel leg's real
  duration. Previously the whole probe cycle was sampled, so a
  slow DNS/route leg stretching a healthy cycle to the 5s budget
  reported p50=p95=5000ms. No successful probe yet:
  `probeRtt n/a (no successful probe yet; N failed)`.
- Per-connection peer-reset lines (`SSH data forwarding
  interrupted: Broken pipe`) are sampled (first + every 100th
  with count); WARN/tunnel errors unsampled.

## 5.3.1 — Network-watcher self-trigger fix (v8.9.1)

Live Linux log (2026-12-18, SSH+TUN): ~1s after full-device
routing verified, the network watcher reported a physical
network change and tore the tunnel down, looping reconnects;
rapid redials then tripped server-side key-exchange refusals.
Root cause: sing-box `auto_route`/`strict_route` can install a
true default route (0.0.0.0/0, ::/0) via the TunnelNest TUN
device, and the Linux watcher accepted any default row in
`/proc/net/route` / `/proc/net/ipv6_route` as physical-network
identity — it was watching its own TUN come up and go down.

- Physical identity now excludes our own TUN on every platform:
  routes via the owned device (by name or by holding a TUN
  address, so renamed utun/tun devices count), gateways/nexthops
  inside the configured TUN subnets (`tun-address4/6`), and
  addresses inside those subnets. The physical default
  (Wi-Fi/Ethernet via the LAN gateway) is unchanged. macOS falls
  back to the physical default in `netstat -rn` if `route get
  default` ever returns the TUN, and keeps the previous identity
  if none is visible. Windows already excluded the TunnelNest
  alias and now also filters TUN-subnet gateway/address rows.
- Network-change log lines carry the actual diff:
  `Physical network changed: [v4:wlp1s0:10.151.166.208|...] ->
  [...]` (and the equivalent for upstream DNS), so one line
  identifies what flipped.
- A network-change recovery no longer resets the retry
  policy/consecutive-failure count; only a >=60s healthy session
  restores the fast budget.
- Server closing during SSH key exchange before presenting a
  host key (TLS already verified) is classified as transport
  with a longer minimum backoff — 5s doubling to 60s, jittered,
  logged as "server closed during key exchange; backing off
  (possible rate limit)" — instead of 2/4/8s redials feeding a
  rate limiter. Host-key/identity refusals are unchanged and
  still permanent.
- Pool teardown disconnects sessions again after background
  jobs stop, and a replenishment session that finishes
  authenticating during teardown is closed instead of installed,
  so old sessions do not linger server-side across attempts.
- sing-box per-DNS-query INFO lines (inbound DNS packet,
  exchanged/cached records, redirect connections) are sampled
  like per-connection lines; errors/warnings are never sampled.

## 5.3.0 — Connection improvements (v8.9)

Three-phase reliability/speed/logging/tunneling plan on top of
5.2.1. New settings are opt-in and off by default unless noted;
verified-TLS default, host-key and credential protections are
unchanged, and session-only credentials still never persist.

**Recovery (Phase 1).** The health gate is download-aware: probe
failures no longer restart a tunnel that is verifiably
downloading (upload alone never counts). Forwarded connections
get idle (600s) and half-close (30s) bounds; a timed-out channel
open retries once on another pool session and marks the slow
session suspect; the first retry after ≥60s healthy is
near-immediate (200ms); pool replenishment backs off with
summarised logging. Exit-IP lookup failure now proceeds in a
clearly logged unverified/degraded state when HTTPS, DNS and
route checks pass (`-require-exit-ip` restores strict failure; a
mismatched exit still always fails). Lock poisoning no longer
cascades, and log redaction/file I/O moved off the status lock.
Auth-failure messages name the actual method (password vs key).

**Speed (Phase 2).** Backup endpoints (`-backup-endpoints`)
rotate only on transport failure, never on auth/host-key/
TLS-trust/config failure. Lazy SSH pool (first session carries
traffic while the rest fill), parallel TUN startup and exit
lookups, raced probe endpoints (`-probe-endpoints`), SSH
keepalive liveness probes with HTTPS fallback, cached TLS
connector setup, per-address connect timeouts with Happy
Eyeballs, faster network-change polling (~2–3s Linux, ~5–6s
elsewhere; native event watchers deferred), parallel DNS with
persisted last-known-good endpoint addresses, and opt-in early
SOCKS reply (`-socks-early-reply`). Pool default stays 2:
loopback benchmarks showed no meaningful gain at 3–4. The
intermittent benchmark stall was traced to the test echo
fixture (alternating 4 KiB read/write wedging the session task)
and fixed there; it was not a forwarding regression.

**Logging (Phase 3).** Bounded queue to a dedicated writer
thread (overflow drops counted in status/heartbeat, producers
never block), session/attempt/connection correlation ids,
sampled per-target failure warnings with top-destination
summaries (ERROR reserved for tunnel faults), 60s heartbeat
with measured probe RTT p50/p95, pool channels and real
throughput rates, `-log-level` filter, optional NDJSON log
file (`-log-format`), stable error codes (`E-SSH-AUTH`,
`E-TLS-TRUST`, `E-HOSTKEY`, `E-TRANSPORT`, `E-DNS`, `E-TUN`,
`E-CORE`, `E-CONFIG`) with remediation in logs and the UI error
area, redaction golden tests, and a panic hook writing to the
session log.

**Tunneling (Phase 3, all opt-in).** Xray mux, sockopt
(TCP Fast Open, keepalive interval; MPTCP/BBR on Linux only),
TLS fragment/noise; SSH ALPN (`-ssh-alpn`) and first-flight
write splitting (`-tls-record-fragment`), research-grade with
no evasion promise and unchanged verification. UDP in SSH mode
remains rejected/never leaked (use Xray for UDP; UDP-over-TCP
relay evaluated and deferred — no cooperating server protocol).
Stall-based MTU suggestion with opt-in `-mtu-auto-apply`
(never a silent MTU change). DoH endpoint bootstrap
(`-dns-bootstrap-doh`, off by default; pre-tunnel query reveals
the endpoint hostname to the resolver).

**Deferred, honestly:** live Xray stats gRPC client (config and
poller plumbing are in; counters stay unavailable and are never
fabricated), TLS session resumption (could not be proven clean
against the benchmark flake), native network-change event
watchers, UDP relay for SSH, and soak/multi-platform live
acceptance. Windows TCP keepalive and the Linux-only sockopt
fields are inspection/structure-verified, not live-verified.

## 5.2.1 — Security dependency bumps (v8.8)

Lockfile-only security release on top of 5.2.0; no UI or behaviour
change, so the large-download retest can run on this build directly.

- `serde_json` 1.0.154 → 1.0.157 (RUSTSEC-2026-0649/-0650/-0659:
  RawValue validation skip and stack overflow parsing untrusted
  `Value` JSON — reachable through VMess share-link import).
- `url` 2.5.8 → 2.5.9 (RUSTSEC-2026-0592) with
  `form_urlencoded` 1.2.2 → 1.2.3.
- `openssl` 0.10.81 → 0.10.82 with `openssl-sys` 0.9.117 → 0.9.118.
- Yanked entries refreshed: `serde`/`serde_core`/`serde_derive`
  1.0.229 → 1.0.230, `pin-project-lite` 0.2.17 → 0.2.19.
- Still scheduled, not in this release: rusqlite/libsqlite3-sys major
  jump (RUSTSEC-2026-0459, low reachability) and the chrono
  unmaintained warning, with the leak/data-safety release.

## 5.2.0 — Large-download stability (v8.7)

Fix for the tunnel reconnecting during large file downloads. Root
cause confirmed in code: the routine health probe (5s budget, 4s
suspect cadence, 3 consecutive failures = restart) queues behind bulk
data on a saturated SSH pipe, so a healthy tunnel under a large
download could fail three probes in a row and restart itself,
killing the transfer. Round-robin channel assignment also let new
connections — including the probe itself — land on the session
already carrying the download.

- **Load-aware health gate (SSH mode).** A failed probe no longer
  counts toward restart while byte counters show real traffic
  flowing (at least 64 KiB at at least 8 KiB/s since the previous
  probe; the probe's own few KiB cannot prove liveness). The log
  says `Probe cycle failed … under load (… KiB transferred …);
  traffic is flowing so the tunnel is alive — not counting toward
  restart`. Restart now requires failed probes *and* stalled
  traffic, so blackhole detection when idle/stalled is unchanged.
  Xray mode has no byte counters, so its gate is unchanged.
- **Least-loaded session assignment.** New channels (and therefore
  the health probe, which arrives through the same SOCKS path) go
  to the pool session with the fewest active channels instead of
  round-robin; ties still spread. Pool default stays 2 — raise
  "SSH session pool size" to 3–4 in the profile if your server
  allows more concurrent sessions.
- **Graceful single-session death.** One dead pool session is
  degradation, not disconnection: survivors keep carrying traffic,
  the log announces the degraded pool with per-session channel
  counts, and a replacement is opened in the background (checked
  every 5s). A pool that could only open part of its sessions at
  connect time now also replenishes toward the configured size.
  Full reconnect happens only when every session is dead.
- **Keepalive proof-of-life.** russh already resets missed
  keepalives on any received data, so a flowing download cannot be
  killed by keepalive starvation; the missed-keepalive default is
  raised 3 → 5 (~75s of delayed replies tolerated on saturated
  links). Stalled tunnels are still caught by the health gate and
  the 90s inactivity timeout.
- Buffer/window sizes unchanged: no benchmark evidence justified a
  change (64 KiB copy buffers, 8 MiB SSH window, channel buffer
  200; loopback benchmark unchanged at 0.207ms median RTT and
  15.6 MiB/s aggregate echo, pool=2). TUN MTU stays configurable (`tun-mtu`, default 1500);
  sing-box still exposes no MSS clamp — if large transfers stall
  (not reconnect) on a network, try MTU 1400 in TUN settings.
- Still live-only: a real large download on your Mac/server
  (server-side session/bandwidth limits can still reset a session —
  now survivable if another pool session lives), and MTU behaviour
  on your path.

## 5.1.4 — Dead held-TUN reconnect-loop fix (v8.6.1)

Fix from a live macOS log (2026-12-15): TUN was connected and healthy
for 444s, then sing-box exited (status 0). The dead process was kept in
the fail-closed TUN hold and reused by every reconnect attempt, which
failed readiness in 1–4ms forever in slow-retry, while the log falsely
claimed routes were held fail-closed.

- A held TUN whose process has exited is now detected at attempt start
  and again before reuse, discarded with verified teardown, and
  replaced by a fresh TUN in the same attempt (fresh helper
  authorization may be requested; failures surface as their own error).
- A TUN that dies during a session is never installed into the hold.
- TUN death logs the last core output lines; core log lines have ANSI
  escapes stripped and per-connection INFO lines are sampled with a
  summary count (errors/warnings are never sampled).
- Live TUN fail-closed hold across reconnects is unchanged.

## 5.1.3 — Stitch design-system enhancement (v8.6)

New user-supplied Stitch design implemented over the 5.1.2 codebase;
no behaviour, protocol, or security changes.

- Emerald/green-black Material-style tokens (dark `#0E1511`/`#161D19`,
  accent `#5AF0B3`; light mint-white `#F4FBF4`, primary `#006C4B`;
  orange tertiary `#FFA668`), Red Hat Text / Instrument Sans /
  Red Hat Mono named with system fallbacks — no external fonts or
  CDN assets are fetched (offline, strict CSP).
- Layout: full-width top header with status pill and Add / Import,
  Active Tunnel rail (state inner panel, stage chips, TUN toggle,
  spec cards), Profile Library and Connection Quality in the right
  column, thin mono status bar; stacked mobile layout with
  bottom-sheet dialogs.
- Server cards: flat 12px cards, mode/latency header, amber trust
  strip, ghost icon actions with Connect/Disconnect bottom-right.
- All 5.1.1 trust fixes, the 5.1.2 TUN readiness fix, centred log
  dialog with modal yield, toasts, and server-card layout fixes are
  preserved.

## 5.1.2 — TUN readiness fix (v8.5.1)

Fix from a live macOS log (2026-12-15): SSH and SOCKS verified and app
traffic already flowed through TUN, yet full-device readiness failed
for 30s per attempt reporting the direct system exit IP, looping
reconnects until the helper disconnected.

- Root cause: probe HTTP clients were cached process-wide with
  connection pooling. A system-exit connection opened before TUN
  routes were effective stayed pooled, so every readiness retry
  reused that direct connection and kept reporting the real exit IP
  even after routing worked.
- Probe clients (system and SOCKS alike) are now built fresh for
  every check with pooling disabled and `Connection: close`, so each
  check observes current routing and re-resolves DNS. Exit-IP
  matching is unchanged: full-device mode still requires the system
  exit to equal the verified proxy exit.
- Readiness progress is logged (throttled): each mismatch shows the
  check number, actual system exit and expected proxy exit.
- A routing/readiness failure no longer burns the core-restart
  budget or logs "Core process failure"; only an actual core process
  exit (proxy or TUN) uses that budget. TUN stays installed
  fail-closed during reconnects as before.

## 5.1.1 — Trust release (v8.5)

Security fixes from the 2026-12-15 deep audit. Honest note: in 5.1.0
and earlier, new profiles could default to unverified TLS, session-only
credentials could be saved to disk by Edit/Favorite, and share-code
import always failed. Check profiles created recently: if Certificate
verification shows Compatibility, switch it to Automatic.

- C1: new profiles default to verified TLS (`auto`) in both editor
  selects and `newProfile()`; existing explicit `insecure` profiles are
  preserved and keep their trust badge, never silently changed.
- C2: share-code import works end-to-end; the backend accepts and
  honours the UI's `sessionOnly` field (unknown fields still rejected).
- C3/H1: session-only credentials never persist via Edit or Favorite.
  The editor checkbox and badge read `sessionOnly` (not
  `needsCredentials`), and favouriting uses a dedicated
  `profiles/favorite` endpoint that updates only the favorite column —
  it can neither persist credentials nor destroy the in-session copy,
  and failures are reported instead of masked as saved.
- M3: SSH host-key precedence is now trusted fingerprint ->
  known_hosts -> trust-on-first-use; a changed known_hosts key is
  refused even with TOFU enabled.
- M5: log/diagnostics redactor covers the SSH key passphrase and
  private-key blocks.
- M7: key-only SSH (key file, no stored password) validates and saves
  in the editor and backend; username is required, password only when
  no key file is set.
- Regression tests named for each promise drive the real editor,
  import payload (through the real router/DTO), and save paths, with
  database-bytes searches for the session-only secret.

## 5.1.0 — Stitch design (v8.4)

- Design updated from the user's Stitch export (desktop + mobile):
  mint #22E5B2 on dark navy #0E1321/#161B2A and light lavender-white
  #FAF8FF, flat 24px panels, top header with mint Add / Import pill
  (no sidebar), connection hero left with big CONNECTED/READY state
  word in a dark inner panel, profile library right with flat server
  cards and mint Run pill, thin full-width status bar, Stitch mobile
  layout at small widths. Fonts named Afacad Flux / Instrument Sans /
  Spline Sans Mono with system fallbacks; nothing is fetched externally.
- All features and recent fixes preserved: centred connection log
  dialog with modal yield, server-card layout, toasts, responsive
  sheets, delete/last-profile, shortcuts, state semantics.
- CSS !important budget lowered 199 -> 159.

## 5.0.5 — Server card layout fix (v8.3.2)

- Profile/server cards are a single flex column in a library grid that
  never creates a card narrower than 320px. The legacy multi-column
  card grid squeezed the title until long profile names broke
  character per line and the action row overflowed the card.
- Profile name clamps to two lines with a full-name tooltip; endpoint
  truncates with ellipsis and tooltip; mode/state never wrap; badges
  wrap cleanly with the trust badge full width; actions stay one row
  (pinned to the card bottom) and wrap gracefully on tiny cards.

## 5.0.4 — Connection log centring fix (v8.3.1)

- Connection activity dialog is centred in the viewport in expanded
  mode and anchored bottom-right above the status bar when compact.
  It previously rendered offset over the dashboard because it lived
  inside a glass panel whose backdrop-filter became its containing
  block; it now sits at body level like every other dialog.
- Status bar is inset clear of the left rail (collapsed and expanded).
- Profile card actions fit one row at desktop width; trust badge wraps
  cleanly; admin notice is a proper notice chip.

## 5.0.3 — Nest design (v8.3)

Approved "Nest" stitch design implemented over the Console structure;
no backend or feature changes. Dialog layering, modal yield, responsive
sheets, toasts, shortcuts and state semantics are preserved.

- Deep-space surfaces with electric mint accent, amber warning, red
  error; light and dark themes. Clean sans UI font; monospace only for
  data (IP, latency, logs, endpoints, prompt, status bar). Dropdown
  menus are sans, rounded and glass.
- Large rounded glass panels (20–24px), soft shadows, orb glow in the
  connection hero, big colour-coded state word, grouped quality.
- Library toolbar compressed to two rows at desktop width; editor
  Favorite is a compact toggle row; light-theme eyebrows are teal.
- Large screens centre the content and use a two-column library.
- CSS `!important` budget lowered 237 → 199.

## 5.0.2 — UI/UX polish (v8.2)

Audit-driven Console polish; no backend or feature changes.

- Connection state is colour-consistent everywhere: status word, state
  tag and primary button (green connected, amber connecting/verifying/
  degraded, red error). Disconnect is a red outline button, error
  offers "Retry connection" in red — neither looks like Connect.
- Profile cards: labelled green Run button, danger action separated,
  individual badge chips with colour-coded latency, SELECTED status,
  picked/running accent bar.
- Library toolbar: segmented filters, growing search, secondary
  "Measure all latency" (navy leftover removed in dark theme).
- Empty and no-results states offer the next action (Add SSH / Add
  V2Ray / Import, or Clear search & filters).
- Full-device VPN shows an explicit ON/OFF chip; quality panel sits on
  its card with tabular numbers; reactor/power button is visible and
  clickable beside the selected profile.
- Editor: required-field marks, "Unsaved changes" indicator, larger
  footer targets. Stronger focus rings, disabled/busy button states.
- CSS `!important` budget lowered 239 -> 237.

## 5.0.0 — 13-phase roadmap implementation

Implements the 13-phase roadmap on top of the v7.3 / 4.3.0 Console build.
Items marked **live-pending** are implemented and unit/CI-verified but
still need on-device confirmation before they can be claimed as proven.

### Security and reliability (Phases 1–4, 7)

- Elevated helper only executes cores from bundled/verified locations
  (no arbitrary user paths, no PATH fallback when elevated) and verifies
  SHA-256 against the core manifest, which now carries per-binary
  digests. Fails closed with a clear error.
- Health probes run in parallel under a hard budget
  (`-health-probe-budget`, default 5s): blackhole detection is ~12s
  class instead of ~2 minutes.
- Orphan TUN recovery: ownership file + startup reclaim of orphaned
  sing-box/routes after a crash, identity-verified before killing.
- Credentials: session-only toggle in editor/import (passwords never
  touch disk); saved profiles are AES-256-GCM encrypted at rest with a
  per-install key in the OS keyring, plaintext rows migrated in place
  with fallback to plaintext if the keyring is unavailable. Password
  fields are `type=password` with Show/Hide.
- Optional pre-connect kill switch (`-pre-tun-kill-switch`, default
  off) closes the initial-connect leak window. **Live-pending** packet
  proof.
- Secondary in-tunnel DNS (`-tun-dns-server-2`), DNS-degraded state
  distinct from tunnel failure, documented rule precedence, optional
  known-DoH/DoT blocking (`-block-doh`).
- SSH: public-key auth (`-ssh-key-file`, optional passphrase, local
  only, never shared), legacy-algorithm toggle
  (`-ssh-legacy-algorithms on|off`, default on), pool replenishment
  replaces dead sessions (host-key change during replenishment is
  fatal), hot-path log gating (`-log-channel-events`).

### Protocols and profiles (Phases 5–6, 9)

- Fail-loud link import: unsupported parameters (`encryption=`,
  truthy `allowInsecure`, gRPC `authority`, `ech`, KCP/QUIC, …) are
  rejected by name instead of silently ignored; existing saved profiles
  still load. Fragment/`ps` auto-naming, bulk import with per-line
  report, trust badges for insecure/TOFU profiles.
- Favorites, groups, credential-free latency measurement, quality
  scoring, sort/filter/search, and opt-in group failover with cooldown
  (never on authentication/identity/configuration failures).
- Status quality: probe latency/success rate, uptime, exit IPv4/IPv6,
  SSH byte counters (Xray counters unavailable and reported as such),
  real-sample latency sparkline, unified diagnostics bundle with
  redaction, REALITY preflight and editor fields (pbk/sid/flow).

### Desktop UX (Phase 8)

- Focus management and ARIA throughout (dialogs, tabs, log, filters,
  stages), system theme, backend-stored preferences, settings dialog.
- Tray icon with Show/Quit, close policy (disconnect default, opt-in
  minimize-to-tray), window geometry restore, start-at-login
  (LaunchAgent/XDG/Windows Run), single-instance enforcement.
  **Live-pending** on macOS/Windows.

### Platform and CI (Phases 10–12)

- macOS Apple Silicon (`macos-14`) joins Intel in CI with release-profile
  `.app` builds, tests, SBOM and a best-effort GUI launch smoke.
- Linux arm64 (Ubuntu 24.04, `ubuntu-24.04-arm`) is a supported,
  published tier alongside x64 Ubuntu/Fedora/Arch and Windows x64.
  Support tiers and uninstall/cleanup are documented in
  `docs/SUPPORT.md`.
- GUI smoke gates: Xvfb launch + screenshot on Linux (blocking),
  best-effort launch/quit smoke on macOS and Windows (hosted desktops
  are not deterministic; rationale in the workflows).
- Rendered-UI PR gate: headless Chromium with a stub API checks console
  errors, overflow at 1280/390px, dropdown and delete flows, and basic
  accessibility (names, labels, focus visibility, token contrast).
  CSS `!important` count is budget-gated so it can only shrink.
- Fuzz property sweeps in PR CI: SOCKS parser plus new share-code
  decode, link-import and routing-rules targets (also cargo-fuzz ready).
- Scheduled, report-only coverage (cargo-llvm-cov) and loopback
  benchmark workflows; neither blocks merges until baselines exist.

### Supply chain and release (Phase 12)

- Xray v26.11.9 and sing-box v1.14.9 are pinned in
  `scripts/core-pins.json`; downloads verify against GitHub metadata
  always and the pinned digest when present, failing closed on mismatch.
  Per-asset digests were populated from the pinned releases'
  metadata on 2026-12-15 and release CI sets
  `TUNNEL_REQUIRE_CORE_PINS=1` (missing digest also fails closed).
- Rust toolchain pinned in `rust-toolchain.toml` (1.100.0).
- CycloneDX SBOM per build (`scripts/generate_sbom.py`: Cargo, npm,
  pinned cores) published with checksums and build-provenance
  attestation.
- Dependabot for cargo/npm/GitHub Actions; scheduled dependency audit,
  initially non-blocking until the advisory baseline is triaged.
- Release channels documented (`docs/RELEASE.md`): stable, beta
  (`X.Y.Z-beta.N`, GitHub prerelease, never offered by the stable update
  check) and dev; signing/notarization runbook with a fail-closed
  `require_signing` gate that stays off until Developer ID/Authenticode
  secrets exist — builds remain unsigned until then, and say so.
- GitHub Actions remain major-version pinned; SHA pinning is an open
  follow-up (SHAs must be resolved, never invented).

### Decisions (Phase 0)

- ADR 0001: Tauri is the only supported shell; Electron is deprecated
  and frozen (not deleted yet — removal plan and rationale recorded).
- ADR 0002: elevated-helper model. ADR 0003: credential storage model
  and its non-negotiable rules.

### Live-pending (not yet proven on hardware)

- Real connect/TUN fail-closed, route cleanup, network switch,
  blackhole/slow-retry, leak/DNS packet capture, session-pool throughput
  and UDP behaviour on the user's Mac and on Windows/Linux devices.
- macOS/Windows GUI smoke, signing/notarization, and the first signed
  stable release through the `require_signing` gate.
- The first audit/coverage baselines and a real pinned-core fetch in CI.

## 4.3.0 — v7.3 Console design

Console UI (mono dropdowns, tmux status bar, live prompt, honest
CONNECT/VERIFY/CONNECTED stages, log filters, shortcuts), delete-profile
and last-used-profile fixes, on top of the v7/v7.1 reliability plan.
