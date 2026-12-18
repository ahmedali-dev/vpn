# Changelog

All notable changes to TunnelNest. Versions follow `docs/RELEASE.md`
(stable `X.Y.Z`, beta `X.Y.Z-beta.N`).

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
