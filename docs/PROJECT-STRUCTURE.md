# TunnelNest feature and service guide

Start with this guide when you want to change a feature. Each source file begins with a short comment explaining its responsibility. Public root exports in `src/lib.rs` keep existing integrations working while implementations live in the folders below.

```text
src/
  lib.rs                          TunnelNest application library
  main.rs
  domain/
    health.rs                     When to test a connection, and what a result means
    history.rs                    What happened during a session, in the order it happened
    mod.rs                        Rules without input or output
    recovery.rs                   Connection recovery policy
    server_switch.rs              When to leave a server that stays down, and where to go
    state.rs                      The states of a connection, and the moves between them
  features/
    diagnostics.rs                Profile diagnostics feature
    mod.rs                        Business features
    notifications.rs              Notification feature
    routing.rs                    Split-routing feature
    support_bundle.rs             Support bundle (Phase 3)
    traffic.rs                    Traffic failure tracking feature
    tun.rs                        Full-device VPN settings
    updates.rs                    Manual release checks
    configuration/
      mod.rs                      Connection configuration feature
      protocols.rs                Protocol import service
      wireguard.rs                WireGuard settings
    connections/
      core_logs.rs                External-core log adapter
      dns_forwarder.rs            In-tunnel racing DNS forwarder
      endpoint_latency.rs         Remembered connection times of backup addresses, used to try fast ones first
      forwarding.rs               SSH SOCKS forwarding service
      handover.rs                 Make-before-break after a physical network change (SSH mode)
      health.rs                   Connectivity and readiness service
      held_lookup.rs              Server name lookup while the TUN is held
      mod.rs                      Connection business orchestration
      orchestrator.rs             One connection session
      outage.rs                   Where a connection problem is
      pac.rs                      PAC feature adapter
      preparation.rs              Connection preparation service
      server.rs                   A server a session may use
      server_check.rs             Tests one server with a short real connection
      session.rs                  Connection session lifecycle
      status.rs                   Session state and reporting
      target.rs                   The server a session currently connects to
      tests.rs                    Regression tests for connection orchestration and recovery
      tun_hold.rs                 Fail-closed TUN hold across reconnects
      tun_ownership.rs            TUN ownership state and orphan recovery (roadmap L-2)
      upkeep.rs                   SSH pool upkeep
      attempt/
        backend.rs                The part of a connection that differs between protocols
        mod.rs                    One connection attempt
        probe.rs                  The routine check of a running connection
        readiness.rs              Full-device mode
        stats.rs                  Byte counters of a proxy core, polled into the Reporter
        tun_start.rs              Starting the sing-box TUN, and discarding a held one that has died
        verification.rs           Strict startup tests (`-require-exit-ip`)
    profiles/
      mod.rs                      Profile feature
      model.rs                    Saved profile model
      service.rs                  Profile business rules
      sharing.rs                  Portable profile sharing feature
  infrastructure/
    cryptography.rs               Encryption primitives
    hostname.rs                   Initial-packet hostname decoder
    logging.rs                    Private log storage service
    mod.rs                        Technical services and external adapters
    network.rs                    Read-only OS network service
    persistence.rs                Local SQLite profile repository
    privileges.rs                 OS privilege query
    cores/
      mod.rs                      External networking core adapters
      process.rs                  Networking core process service
      sing_box.rs                 Client configuration for WireGuard, Hysteria2 and TUIC
      stats.rs                    Live traffic counters from the networking cores
      tun.rs                      Networking core tun service
      xray.rs                     Networking core xray service
    transport/
      http_proxy.rs               HTTP CONNECT and payload service
      mod.rs                      Verified SSH/TLS transport service
      ssh.rs                      SSH transport and identity service
      tls.rs                      TLS verification service
  interfaces/
    desktop.rs                    Native desktop interface
    lifecycle.rs                  Desktop lifecycle helpers
    macos_notifications.rs        macOS notification adapter
    mod.rs                        Application entry interfaces
    control/
      assets.rs                   Embedded desktop assets
      diagnostics.rs              Control diagnostics projection
      helper.rs                   Elevated helper client
      http.rs                     Authenticated HTTP interface
      mod.rs                      Local control interface
      server.rs                   Control server lifecycle
      service.rs                  Local control service
      tests.rs                    Authentication, helper lifecycle and log cursor regression tests
      api/
        checks.rs                 Tests of saved servers
        mod.rs                    What the window and the command line can ask for
        profiles.rs               Saved servers
        settings.rs               Saved settings and log files
        support.rs                The support file

desktop/ui/
  app.js                          Application startup
  dropdowns.js
  profile-input.js
  profile-options.js
  qr-reader.js
  qrcode.js                       qrcode @param typeNumber 1 to 40 @param errorCorrectionLevel 'L','M','Q','H'
  share-qr.js
  themes.js
  features/
    activity.js                   Live connection activity controller
    command-palette.js
    connection.js                 Connection actions controller
    dashboard.js                  Main screen
    editor-sections.js            Editor sections, usage presets and the pre-save test
    events.js                     Events card
    live-log.js                   Live log window
    log-view.js                   Readable log rows
    navigation.js                 Pages, settings, shortcuts and everything that opens the "Add a server" form
    notifications.js              Notification preferences controller
    profile-arguments.js          Profile argument mapping service
    profile-editor.js             Profile editor controller
    profile-library.js            Operation feedback banner (#operationFeedback in index.html)
    reconnect-settings.js         Reconnect settings form
    saved-logs.js                 Saved-log viewer controller
    server-check.js               Test servers
    server-list.js                The servers beside the main screen, and the same choice as a menu when the window is nar
    sharing.js                    Profile sharing and import controller
    sni-box.js                    The SNI box
    support-bundle.js             Support bundle + log retention (Phase 3), in Settings
    trust.js                      SSH trust controller
    tunnel-panel.js               Status panel
    updates.js
  shared/
    sni.js                        SNI host names
    state.js                      Shared UI state and control API
```

## Where a change belongs

Put rules that need no network, files or clock in `domain/`; `tests/architecture.rs` checks that it imports nothing else. Use `features/` for what the application does with them: validation, connecting, profiles and notifications. Use `infrastructure/` for database queries, cryptography, network inspection, TLS/SSH IO and external process operations. Use `interfaces/` for HTTP/IPC authorization, request/response mapping and OS integration. UI controllers render state and request operations through `api()`; backend validation remains authoritative.

For example, adding a new profile option usually touches configuration validation, its UI form/argument controller, and portable sharing if the flag should be exported. A connection recovery change belongs in the connection feature and recovery policy, rather than in the window controller. A database column change belongs in persistence and the profile serialization contract.

This is a pragmatic module structure: orchestration calls technical services directly. It does not introduce a dependency-injection framework. Each extracted Rust service declares its imports explicitly; sibling helpers stay private to their feature.

## Comments you can extend

Use a file header like this for a new service:

```rust
//! Profile verification service.
//!
//! Purpose: validate a profile before any network operation.
//! Inputs: validated profile options. Output: a verification result.
//! Side effects: none. Called by the control API and tests.
```

Add comments beside decisions that explain *why* the rule exists: for example, why a changed SSH key is rejected or why a direct routing rule permits a different system exit IP. Avoid comments that merely repeat a function name. Keep schema, encryption AAD, control authentication, host-key verification, route ownership and cancellation/cleanup rules unchanged during organizational edits.

## UI module loading

Application controllers are strict classic scripts sharing the existing page state; they are not independent ES modules. Keep their declared order when changing dependencies. Add a new controller to all three places: `script-manifest.json`, the script tags in `index.html`, and the explicit allowlist in `src/interfaces/control/assets.rs`. `app.js` must remain last. The manifest/HTML order test, separate-script VM test and HTTP asset test cover this contract. QR vendor files retain their licenses and remain separate from application controllers.

## Compatibility

Existing paths such as `tunnelnest::runtime::Session`, `tunnelnest::config::Config`, `tunnelnest::store::Store` and `tunnelnest::transport::connect_ssh` remain exported from `src/lib.rs`. The refactor does not rename CLI flags, API routes, serialized profile fields, share-code formats, SQLite tables or OS configuration directories.

## Verification

Run `cargo fmt --all --check`, strict Clippy and `cargo test --profile ci --locked --features desktop`. Run the desktop Node tests and Python tooling suite as before. Native Windows/Linux/macOS authorization and live full-device routing still require real-device acceptance testing; a source refactor and local fixtures do not certify those behaviors.

## Updates

- `src/features/updates.rs`: manual GitHub release comparison and fixed release URLs.
- `desktop/ui/features/updates.js`: update-check dialog.
- `desktop/updates.test.cjs`: manual update-check UI tests.
