<p align="center"><img src="docs/images/logo.svg" width="112" alt="TunnelNest logo"></p>

<h1 align="center">TunnelNest</h1>

<p align="center">A VPN app for Linux: SSH over TLS, VLESS, VMess, Trojan, Shadowsocks, Hysteria2, TUIC and WireGuard in one window.</p>

<p align="center"><a href="https://github.com/ahmedali-dev/vpn/releases/latest"><b>Download the latest release</b></a></p>

![Main screen: connection, SNI host, speed graph and connection log](docs/images/home.png)

| Light | Ocean |
|---|---|
| ![Main screen in light mode](docs/images/home-light.png) | ![Main screen with the Ocean theme](docs/images/ocean.png) |
| **Servers** | **Small window** |
| ![List of servers with their delay](docs/images/servers.png) | <img src="docs/images/small.png" width="300" alt="Main screen in a small window, with the dock at the bottom"> |

The pictures show sample data.

## Install

Download the package for your system from the [latest release](https://github.com/ahmedali-dev/vpn/releases/latest), then run the matching command in the download folder:

```sh
# Fedora 45 (Fedora 44: the file with fc44)
sudo dnf install ./tunnelnest-rust-*.fc45.x86_64.rpm
```

```sh
# Ubuntu 24.04
sudo apt install ./tunnelnest-rust_*_ubuntu24.04_amd64.deb
```

Releases are for 64-bit Intel/AMD Linux and are not signed; `SHA256SUMS.txt` holds the checksums. What changed: [CHANGELOG.md](CHANGELOG.md).

## About the code

A Rust implementation of the tunnel engine, local control service, and native desktop window. The existing HTML/CSS/JavaScript interface is embedded into the Rust binary. The native desktop shell uses Tauri 2 and the operating system webview; the previous direct Wry/Tao shell has been replaced. **Electron is deprecated** (frozen compatibility surface, not published; see `docs/adr/0001-shell-decision.md`). No Go executable or Go toolchain is needed to run or build this port.

The application source, Cargo manifest, desktop UI, and scripts live directly in the Git repository root. Run all commands below from that root. Older source is preserved in local archives (see below).

## Build and run

Install stable Rust and OpenSSL development libraries, including static archives. On macOS, `brew install openssl@3 pkg-config` supplies these. Linux additionally needs a C compiler, pkg-config, and OpenSSL headers. The Tauri desktop feature also needs GTK 3 and WebKitGTK 4.1 development packages on Linux, or the WebView2 runtime on Windows. The frontend is plain HTML/CSS/JavaScript bundled by Tauri; no frontend build server is required. Node is only needed for the optional Electron shell and existing JavaScript tests.

```sh
# From the repository root
cargo build --release --features desktop --locked
./target/release/tunnel --desktop
```

With the desktop feature enabled, launching without arguments also opens the Tauri window. For a smaller CLI/browser-only build:

```sh
cargo build --release --locked
./target/release/tunnel -ui
# Headless control API:
./target/release/tunnel -ui -ui-no-browser
```

The CLI accepts the original single-dash flags and double-dash equivalents. `--help` lists options.

```sh
./target/release/tunnel -mode xray -v2ray-link 'vless://YOUR_LINK' -socks-port 1082
./target/release/tunnel -mode ssh -H server.example -P 443 -u username -p password \
  -S tls.example -ssh-host-key 'SHA256:TRUSTED_FINGERPRINT'
```

Xray and sing-box remain external networking cores, as in the Go app. Place them in `cores/` beside the binary or on PATH, or use `-v2ray-binary` and `-tun-binary`. Keep Xray's `geoip.dat` and `geosite.dat` alongside it.

Build the native engine into the expected desktop runtime layout:

```sh
TUNNEL_PACKAGE_TARGET=linux-x64 python3 scripts/fetch-cores.py
python3 scripts/build.py
./dist/runtime/linux-x64/tunnel --desktop
```

Local release builders support matching native hosts: `linux-x64` (Ubuntu/Fedora/Arch), `linux-arm64` (Ubuntu 24.04), and `win32-x64`. Windows ARM64, other distributions’ native ARM64 packages, and 32-bit builds are not provided. Set `TUNNELNEST_CLI_ONLY=1` to omit the native window. The fetch script downloads the core versions pinned in `scripts/core-pins.json` and verifies SHA-256 (GitHub release metadata always; the pinned per-asset digest when present, failing closed on mismatch).

## Behavior

- SSH over TLS with password authentication, known_hosts or SHA-256 SSH fingerprints, explicit session first-use trust, HTTP/HTTPS CONNECT proxies, and bounded custom payload templates.
- VMess, VLESS, Trojan, plain SIP002/legacy Shadowsocks links and manual Shadowsocks, TLS/REALITY, WebSocket, gRPC, HTTP, HTTPUpgrade, and XHTTP configurations through Xray/V2Ray.
- Certificate validation (**Automatic**); new servers in the window start with **Compatibility**, see below. Alternate SNI can use an automatically discovered certificate pin only after verification against the real hostname. Explicit `insecure` compatibility pins are kept only for the current connection session. SSH key trust remains independent.
- Hysteria2 and TUIC links through the bundled sing-box, with UDP. Certificates are always verified. Automated tests cover parsing and configuration; `docs/connection-recovery.md` describes health checks.
- Loopback SOCKS5 and PAC, capped SSH connections, optional strict connection tests (`-require-exit-ip`; off by default), liveness monitoring, reconnect backoff with a slow-retry mode (about every 60s after the fast budget, until you disconnect; trust/auth/configuration errors still stop immediately), child-process cleanup, and private temporary configs.
- Full-device sing-box routing with upstream exclusions, tunneled DNS, Linux auto_redirect, and a second check through system routing. SSH carries TCP; general UDP is rejected. IPv4 compatibility filters AAAA and HTTPS/SVCB DNS hints. For cached IPv6 TLS/HTTP destinations it recovers the visible server hostname and forwards the original request unchanged through SSH with remote DNS. Other literal IPv6 destinations remain blocked. If an application retains encrypted or non-HTTP IPv6 requests from before VPN activation, restart that application to clear its cache; disable IPv4 compatibility only when the SSH server supports IPv6.
- The Tauri window supports administrator authorization and saving profile/QR files. The elevated helper exposes only networking endpoints and stops when its parent lease expires. Profiles and the window remain under the normal user.
- Local profile arguments are stored as readable JSON in the user's SQLite database with owner-only file permissions. No vault password or OS-keychain access is used for new profiles. A one-time confirmed cleanup removes old encrypted profiles and the unused keychain item.
- Compatible `TN2.`, `TN2P.`, and legacy `TN1.` imports. New exports use TN2/TN2P. Transfer existing profiles with shared profile files/codes; the Go SQLite database is not opened or migrated automatically.
- Random session-token authentication, loopback Host/Origin checks, restricted helper routes, request-size limits, and a fixed allowlist of embedded UI assets. Diagnostics omit endpoints, credentials, and raw core logs.

The Tauri configuration lives in `tauri.conf.json`; `build.rs` generates permissions for exactly three application commands. The bundled `main` window can request allowlisted control operations, start the existing administrator helper, and save validated profile/QR exports. Remote web pages receive no capabilities, external navigation and popups are blocked, and a content security policy limits resources to bundled assets and Tauri IPC. The control token remains in Rust and is never placed in the desktop URL or frontend storage. CLI/browser mode retains its authenticated loopback API. Window close and application quit wait for the control service to stop its tunnel/helper before exiting.

`python3 scripts/build.py` continues to use Cargo directly with the Tauri desktop feature; DEB, RPM, Arch x86_64, and Windows portable packaging continue to include cores beside the executable. There is no Tauri JavaScript CLI dependency. `cargo build --release --locked` without `--features desktop` remains the CLI-only build.

The deprecated Electron shell is kept in `desktop/` for compatibility only; no new features land there. It runs the Rust binary from this folder's `dist/runtime/`. Use Node 22.12+ and `npm ci --prefix desktop`, then `npm start --prefix desktop`. The native Rust window needs neither npm nor Electron. Support tiers: `docs/SUPPORT.md`. Release channels and signing: `docs/RELEASE.md`. Architecture decisions: `docs/adr/`.

## Verification

```sh
cargo test --features desktop --locked
cargo clippy --all-targets --features desktop --locked -- -D warnings
cargo fmt --all --check
npm ci --prefix desktop
node --test desktop/*.test.cjs
```

Tests cover imports, TLS and SSH identity rejection, local TLS/SSH forwarding, CONNECT buffering, profile encryption and restart, session credential removal, sharing tampering, Go-generated TN1/TN2/TN2P fixtures, API authentication, core shutdown, and occupied ports. Networking tests bind only local test listeners. Core schema tests run when the platform's `dist/runtime/<platform>/cores` exists; set `TUNNELNEST_CORE_DIR` to another core directory.

Live third-party VPN connections, native authorization prompts, and actual route installation/cleanup still need platform acceptance testing on Windows, Linux, and macOS. A connectivity check is not a leak test or a persistent kill switch. Builds are unsigned; the copied Electron signing configuration is not a native Rust packaging/signing pipeline.

## Push code and publish a GitHub release

### One-command local builds

Run the matching script from the application checkout. All scripts use the version already set in `Cargo.toml`, fetch checksum-verified networking cores, build the Tauri desktop app, and write packages/checksums to `dist/release/`.

```sh
# Linux: automatically choose Ubuntu 24.04, Fedora 44 or 45, or Arch.
bash scripts/build_for_all.sh
# Or choose a single distribution explicitly:
bash scripts/build_for_ubuntu.sh
bash scripts/build_for_fedora.sh
bash scripts/build_for_arch.sh
# Check dependencies without installing or building (exit 1 when missing):
bash scripts/build_for_all.sh --check
```

On Windows, open **64-bit PowerShell**:

```powershell
.\scripts\build_for_all.ps1
# Or the Windows-only entry point:
.\scripts\build_for_windows.ps1
# Check only:
.\scripts\build_for_windows.ps1 -Check
```

`build_for_all` detects the current OS and runs its native build; it does not cross-compile four operating systems on one machine. Use GitHub Actions below to build all four together. Windows Git Bash can also run `build_for_all.sh`.

Missing Linux dependencies are installed with apt, dnf, or pacman, using sudo only for system package operations. Arch installs missing packages with `pacman -Syu`, which also upgrades the system to avoid partial upgrades. Missing Rust stable is installed through rustup under the invoking user. Windows checks Python, Git, C++ Build Tools/Windows SDK, Rust stable MSVC, WebView2, and vcpkg OpenSSL; missing tools are installed with winget, the signed Microsoft Build Tools installer, and vcpkg. Windows needs Microsoft's App Installer (`winget`) for automatic package installation and may show administrator prompts or request a restart. OpenSSL is built using the same static MSVC triplet as CI. Node/Electron is not needed for these native builds.

These scripts require x86_64/AMD64 hosts, with ARM64 additionally supported on Ubuntu 24.04. Ubuntu/Fedora versions are checked so package labels match the build distribution. To set the version first, run `python3 scripts/version.py X.Y.Z` (Windows: `py -3 scripts/version.py X.Y.Z`). The local build scripts do not commit, push, or publish releases.

### Build Windows, DEB, RPM, and Arch packages without publishing

GitHub Actions builds Windows x64 (`.zip` containing `tunnel.exe`), Ubuntu 24.04 x64 (`.deb`), Fedora 44 or 45 x64 (`.rpm`), and Arch Linux x64 (`.pkg.tar.zst`). Portable Linux `.tar.gz` files are retained. The package installs a `tunnelnest` launcher, application-menu entry, icon, and networking cores. A separate workflow validates macOS Apple Silicon and Intel release-profile builds. Linux ARM64 (Ubuntu 24.04) is built and published alongside x64. See `docs/SUPPORT.md` for tiers.

You can trigger all platforms from a Mac. Install GitHub CLI and authenticate, then install the workflow at the actual repository root:

```sh
brew install gh
gh auth login
python3 scripts/install-workflow.py
```

The helper supports this project being a subfolder of a larger Git repository: it adjusts workflow paths and installs `.github/workflows/rust-release.yml` at the Git root. It refuses to overwrite a different existing workflow; `--output FILE` writes a preview instead. Commit the application changes and workflow, and push them to your default branch. The workflow must be on that branch for GitHub's manual Run workflow button.

Then open **GitHub → Actions → TunnelNest Rust Release → Run workflow**. Alternatively, from your repository:

```sh
gh workflow run rust-release.yml
gh run list --workflow rust-release.yml
# Replace RUN_ID with the completed run's ID:
gh run download RUN_ID --dir dist/downloads
```

Manual runs use the version already selected in Cargo.toml and build downloadable Actions artifacts without publishing a GitHub release. To change the version before committing/building, run `python3 scripts/version.py 1.3.1`. Downloads include SHA-256 sidecars. Tag pushes still create a release through the separate publish job.

To build a Linux package locally, use the matching Linux distro and architecture with Rust, Python 3, GTK 3/WebKitGTK 4.1/OpenSSL development libraries, and its native package tools installed. From the repository root:

```sh
# Ubuntu 24.04 x64 (x86_64/AMD64 only).
export OPENSSL_STATIC=0 TUNNEL_PACKAGE_TARGET=linux-x64
python3 scripts/fetch-cores.py
python3 scripts/build.py
python3 scripts/archive.py --target linux-x64 --distro ubuntu-24.04 --version 1.3.0 --native-package
# Fedora: replace --distro with fedora-45 (requires rpm-build).
# Arch: replace --distro with arch (requires base-devel and zstd).
```

Use the version in Cargo.toml for `--version`. On Windows, build from a Visual Studio/MSVC developer environment with Python 3, stable Rust, and OpenSSL configured as in the workflow; fetch cores with `TUNNEL_PACKAGE_TARGET=win32-x64`, run `scripts/build.py`, and package with `scripts/archive.py --target win32-x64 --version VERSION`. Install Microsoft WebView2 Runtime on the destination machine.

Install the resulting Linux packages with `sudo apt install ./FILE.deb`, `sudo dnf install ./FILE.rpm`, or `sudo pacman -U ./FILE.pkg.tar.zst`. Launch with `tunnelnest` or the application menu. Native package installation and launcher/core startup are checked inside the respective CI containers; live GUI, administrator authorization, and VPN routing still require target-OS testing.

### Publish a versioned GitHub release

The main-folder Bash entry point is `push_and_release.sh`. It uses `scripts/release.sh` for the release process. The script is prepared for later use; creating it does not push code, build an app, or publish a release.

When you are ready, enter a new version as an argument or let the script prompt for it:

```sh
bash push_and_release.sh 1.3.3
# Or prompt for the version:
bash push_and_release.sh
```

The script validates the version, updates version metadata, previews the staged changes, and asks for confirmation before committing and pushing the current branch and `rust-vX.Y.Z` tag. The tag automatically starts the GitHub Actions workflow, which builds Windows x64, Ubuntu DEB, Fedora RPM, and Arch packages and publishes the release after all builds succeed. No separate workflow dispatch is needed. Install Git, Python 3 and `gh`, then authenticate using `gh auth login` before running it. Use a new, unused version for each release.


From the full project root, when you are ready:

```sh
bash scripts/release.sh --version 1.3.1 --repo YOUR_NAME/YOUR_REPO
```

Omit `--version` to enter it interactively before any build. You can also set `RELEASE_VERSION` in the script or environment. Versions use `X.Y.Z`; the script updates `Cargo.toml`, the package entry in `Cargo.lock`, and the copied Electron package metadata. Application builds read the selected version from Cargo.toml.

Install Git, Python 3, and the GitHub CLI first. Run `gh auth login` yourself and ensure your account/token can push code and workflow files. A local Rust toolchain is not required for this release script.

If this project has no Git repository, the script initializes one. If there is no origin, it asks for `OWNER/REPO` or uses `--repo`, connects to that repository if it exists, or creates it private by default. Use `--visibility public` only when you want a new public repository. Existing origins are preserved. The repository contains the full project, including the Rust app and its workflow at the repository root.

The script stages the project, shows the actual changes, and asks before committing and pushing. Cancellation leaves the local version changes staged. After confirmation, it commits, creates a `rust-vX.Y.Z` tag, and atomically pushes the branch and tag. Existing local/remote tags are refused; pushes are never forced. Build outputs and dependencies remain excluded by the existing `.gitignore` files.

The root `.github/workflows/rust-release.yml` reacts to `rust-v*` tags. It checks the version, installs dependencies, downloads verified cores, runs the Rust and interface tests, and builds Ubuntu 24.04 x64, Fedora 44 or 45 x64, Arch Linux x64, and Windows x64. The three Linux jobs compile inside Ubuntu, Fedora, or Arch containers with their own native development libraries. macOS is excluded from the release workflow. Runner labels follow [GitHub's hosted runner reference](https://docs.github.com/en/actions/reference/runners/github-hosted-runners). Private repositories use your account's Actions minutes.

Only after all four builds succeed for a tag push does the publish job create a draft release, upload the three native Linux packages, four portable archives and `SHA256SUMS.txt`, and publish it. Manual runs skip publication. Failed uploads leave a draft that a workflow rerun can resume; already published releases are never overwritten. Optional release notes belong in `release-notes/rust-vX.Y.Z.md`. Otherwise the workflow generates brief runtime instructions. Linux packages use their distribution's OpenSSL, GTK 3, WebKitGTK 4.1, and D-Bus libraries. Arch targets the rolling release at build time. All packages and archives include the required networking cores and their license files.

The versioning, build, packaging, push, and release steps run only when you explicitly execute the script and approve its prompt. Remote Actions execution and all platform builds must still be verified on your GitHub repository.


Release builds use Ubuntu 24.04 and Fedora 44 and 45 containers, all x86_64. No Arch, Windows, macOS, ARM64 or 32-bit packages are published. The workflow uses Fedora's `webkit2gtk4.1-devel`. Packaging verifies that the app, Xray, and sing-box match the selected architecture.

## The window

One screen shows the connection and its button with the **SNI host**, the servers, the download and upload graph, the connection log, the delay, time, data used and cut connections, and the latest events with their cause. In windows narrower than 900 pixels the server list becomes a menu and the pages move to a dock at the bottom. **Servers** holds search, tests, favourites and groups; **Logs** the saved log files; **Settings** everything else.

The SNI host has its own border and colour. Change it on the main screen and press Enter; while connected, the button also connects again. Pasted addresses are reduced to the host name. For a WebSocket server without TLS the box changes the WebSocket host instead, because that is the name the network sees. WireGuard has no name of its own, so the app sends the SNI host in a separate greeting (the first packet of an HTTP/3 connection) just before each handshake; the server ignores it and needs no change. Whether this helps depends on the network. Servers that use none of these say so.

**Add a server** opens one form for SSH, an Xray link or WireGuard. *Simple* holds what is needed to connect, *Security* and *Advanced* the rest. Files, QR images and share codes can be chosen there or dropped anywhere on the window; they are always shown for review first, and never start a connection.

The full-device switch overrides routing for the next connection without changing the saved server. All menus work with the mouse, arrow keys, Home/End, Enter, Space, Escape and by typing. Ctrl+K searches actions and servers. Ctrl+S opens the settings, Ctrl+Shift+S the servers, Ctrl+L shows or hides the connection log and Ctrl+B the sidebar.

To look at the window without an engine or servers, run `node desktop/test-support/preview.cjs` and open `http://127.0.0.1:4173/?state=on`.

New servers use **Compatibility**: the server certificate is not verified, and only the SNI host is sent, so it also connects where the network blocks the server's real name. Someone who controls the network could pose as the server on the first connection. **Automatic** sends only the SNI host too, and verifies that the certificate is trusted and made for the real host name. Choose it when your server has such a certificate; one that the server made itself (self-signed), or a server given only as an IP address, usually needs Compatibility. Servers without TLS, REALITY, Hysteria2 and TUIC keep their own checks. SSH host-key verification is independent. Saved servers keep their own choices.

### WireGuard

Import a `.conf` file, its text, a `wireguard://` link or a QR image. Commands in a file (`PostUp` and similar) are refused and never run. The DNS servers and packet size of the file are used unless you choose others under Advanced. An idle connection counts as healthy; health is based on the last handshake and a real check.

### Backup servers and the retry limit

With **Settings > Connection > Backup servers** on, a server that stays down is replaced by another saved server of the same group. Servers without a group are backups for each other. A refused login or a changed server key never leads to a change. **When the limit is reached** decides what happens after the last attempt: return to the normal connection, or keep traffic blocked until you try again or disconnect (full-device VPN).

## Saved connection logs

**Logs** in the sidebar opens the saved log viewer with file selection, message search, severity filters, live following, full-file download, and a copyable folder path. Routine core output is hidden and repeated failures are combined until **Show details** is on. Clearing the activity panel clears only its display; saved files remain available after disconnecting or restarting the app.

Every connection writes UTC timestamps, severity, component names and correlation ids (`session=`, `attempt=`, `conn=`) to a log file through a bounded queue and dedicated writer thread, so logging never blocks forwarding; dropped records are counted in status and the 60-second heartbeat. Failure lines carry a stable error code (`E-SSH-AUTH`, `E-TLS-TRUST`, `E-HOSTKEY`, `E-TRANSPORT`, `E-DNS`, `E-TUN`, `E-CORE`, `E-CONFIG`) with remediation, and per-target forwarding failures are sampled warnings with a top-failing-destinations summary instead of error spam. `-log-level` filters severity and `-log-format ndjson` writes the file as JSON lines (the in-app log stays text). SSH events include DNS resolution, socket and proxy setup, TLS version/cipher and certificate checks, SSH host-key verification, authentication stages and timeouts, TCP forwarding destinations, transferred byte counts, reconnect attempts/backoff, and cleanup. Xray/V2Ray and sing-box output is labelled by core and stdout/stderr, and HTTPS checks report HTTP status or failure details. Oversized core output lines are omitted to keep memory bounded.

Files live under the normal user's configuration directory at `TunnelNestRust/logs` (normally `~/.config/TunnelNestRust/logs` on Linux). The viewer shows the exact directory. Log rotation caps files at 2 MiB and retains the 20 newest files. On Unix, the log directory uses mode 0700 and files use 0600. Failure to create/write logs is shown in the interface while in-memory activity continues. Helper output is also mirrored into the normal user's files while the helper is attached, with a final capture when it stops.

Known connection passwords, protocol credentials/share links, proxy credentials, authorization headers, and control tokens are redacted before reaching the activity panel or disk. Logs retain server and forwarding destination addresses for troubleshooting. The authenticated log API only lists/reads bounded log files from this directory; arbitrary paths and symlinks are rejected.


Arch release packages use `x86_64`. ARM64 (`aarch64`) machines cannot install these packages; build from source with Cargo and matching networking cores. Ubuntu 24.04 supports local ARM64 packaging; GitHub Actions skips all ARM builds.

## Local legacy archives

The older main-folder files and SSH/Go application are preserved locally in `archives/main-legacy-20261026.tar.gz` and `archives/sshTLS-legacy-20261026.tar.gz`. Each includes a verified SHA-256 manifest and has a checksum sidecar. Archives are excluded from Git because they may contain local settings or logs. The original sources also remain in Git history.

The repository root now contains `Cargo.toml`, `Cargo.lock`, `build.rs`, `tauri.conf.json`, `src/`, `desktop/`, `scripts/`, and `tests/`. Generated `target/`, `dist/`, installed dependencies, and caches remain excluded and have been removed.


### Interface motion and SSH session trust

The interface uses short entrance, dialog and hover transitions, plus a connection indicator while connecting. Reduced-motion preferences disable these animations. Library controls use standard-sized buttons with the existing line icons.

In the desktop editor, first-use SSH session trust is preselected when a profile has no configured host-key fingerprint or known_hosts path. This trusts the first key without independent identity verification, then rejects a different key during reconnects in that session. A configured fingerprint or known_hosts path keeps its verification policy. Unchecking session trust is remembered as `-ssh-trust-on-first-use=false`, including in saved/shared profiles; CLI defaults remain unchanged. The automatic default is also applied when running older desktop SSH profiles without a configured trust policy, without rewriting their saved records.

### Connection verification and diagnostics

Imported protocol profiles preserve the server address, transport Host, and authored TLS SNI independently. An absent SNI remains blank in the editor and import API (`SNI`); `EffectiveSNI` reports the runtime name separately. VMess TLS WebSocket/HTTPUpgrade retains the compatible Host fallback, then server fallback. Explicit overrides, including a cleared override, are preserved. Imports that finish after another profile is opened cannot overwrite the new editor.

Startup progresses through Connecting, Verifying, and Connected. HTTPS through SOCKS must pass before Connected. Full-device mode additionally checks system DNS and compares the system IPv4 exit with the proxy exit while monitoring the underlying processes. IPv6 routes are captured by the generated configuration, but diagnostics explicitly label IPv6 connectivity as not independently verified. System DNS success is a usability check, not proof against every DNS leak.

In full-device mode a retryable failure keeps the TUN and its routes installed fail-closed across reconnects: the backend stops, so tunnelled traffic and hijacked DNS are blocked rather than sent directly during backoff, and the log says so (`tunHeldFailClosed` in recovery status). Split-routing direct rules and LAN bypass keep working as configured. The TUN is removed only on disconnect, on a permanent error, or — except on Linux, and only after one fail-closed attempt with the cached upstream endpoint — when a network change forces DNS re-resolution of a server given by host name; that brief window is logged. On disconnect or permanent failure, sing-box receives a graceful shutdown so it can undo its own route/DNS redirection. TunnelNest checks adapter removal and routes referencing the observed TUN interface; it does not delete another VPN's routes or overwrite system DNS settings. Unverified cleanup remains visible as a terminal failure, including during a requested disconnect.

Health probes run every 30s while healthy and every 4s in suspect mode after the first failure (three consecutive failures restart the connection, so a black-holed tunnel is confirmed in about 12s). Routine probes are a cheap HTTPS check through the tunnel plus system DNS and owned-route presence; the proxy/system exit-IP comparison runs after connect and after each reconnect, not on every probe, so an IP-echo outage cannot mark a healthy tunnel degraded. Resolved upstream addresses, route exclusions and the verified TLS pin are cached across reconnects and refreshed on network change. Core-process deaths get a small bounded restart budget that does not consume the reconnect budget, and core readiness is probed through its SOCKS interface.

Diagnostics include core version strings, verification results, categorized failures, cleanup status, platform/architecture, and a bounded recent-log excerpt. They omit profile arguments and executable paths and redact connection credentials, profile sharing codes, authorization fields, and local control URL fragments. Temporary network failures retain bounded retries; authentication, identity, configuration, permission, and cleanup failures require attention.

### Full-device routing controls

Open a profile → **Connection routing rules**. Add ordered Domain, IP/CIDR, or Application process rules, choosing **Tunnel**, **Direct**, or **Block**. Domain rules include subdomains. **Bypass local networks** sends private IP traffic directly after explicit rules. Unmatched connections tunnel. These settings are saved and shared with the profile; they apply only when Full-device VPN is enabled. Proxy mode leaves these device-routing settings inactive.

DNS interception stays first and DNS queries continue through the tunnel, including names whose connections go directly. The optional UDP 443 block takes priority over user routes. SSH cannot proxy UDP; explicit direct rules can carry UDP outside SSH. Application rules use actual process names and require the platform's process visibility. Domain matching uses DNS reverse mapping and protocol sniffing; cached DNS, encrypted names, and shared IPs can prevent reliable identification, so domain rules are not a security boundary. For local devices, IP rules are more dependable.

CLI example (the JSON flag is the portable representation; the desktop editor provides controls):

```sh
# Append to an existing full-device profile's connection arguments:
-tun -bypass-lan -routing-rules '[{"kind":"domain","value":"example.com","action":"direct"},{"kind":"ip","value":"203.0.113.0/24","action":"proxy"},{"kind":"process","value":"curl","action":"block"}]'
```

The GitHub workflows run on main pushes, pull requests and manual dispatch. They build x64 candidates for Windows and Linux (Ubuntu/Fedora/Arch), plus macOS Intel validation. All ARM/ARM64 CI build jobs are skipped. Tagged releases contain the Windows x64 ZIP plus three Linux x64 portable archives and their native packages (seven archive checksums). Local ARM64 build support remains available.

See [native VPN acceptance](docs/PLATFORM-ACCEPTANCE.md) for Proxy/TUN, rules, sleep/wake, network changes, core crashes, and disconnect cleanup. `scripts/vpn_stability.py` can collect read-only reports on all three operating systems. CI builds and local tests are not a substitute for these physical-device checks; Windows 11 authorization and actual live routing must still be verified on Windows 11.

### Profile and routing reliability

The editor saves transport Host/Path changes for VMess, VLESS and Trojan. Imports retain gRPC service names, XHTTP mode/extra JSON and REALITY spider paths. Unknown VMess TLS values are rejected rather than silently disabling TLS. Plain Shadowsocks links are supported; plugins remain unsupported.

Full-device profiles can set `-tun-address4`, `-tun-address6`, `-tun-stack` (`auto`, `system`, `gvisor`, `mixed`), `-tun-mtu` and `-tun-dns-server` (IP address, default `1.1.1.1`, always reached over TCP through the tunnel). SSH profiles can set `-ssh-pool-size` (1-4, default 2): connections are spread round-robin over several authenticated SSH sessions so one slow download does not stall the others, with failover if a session dies. Xray profiles can set `-xray-log-level` (`none`, `error`, `warning`, `info`, `debug`). The editor exposes these under advanced settings, and they are preserved by profile sharing.

New in 5.3.0 (all opt-in/off by default unless noted): backup endpoints with transport-only rotation, download-aware health gate, lazy SSH pool, parallel startup, SSH liveness probes, persisted last-known-good endpoint addresses, early SOCKS reply, exit-IP-unverified degraded state (strict mode via `-require-exit-ip`), structured logging with correlation ids/error codes/heartbeat, Xray mux/sockopt/fragment/noise options, SSH ALPN + first-flight splitting, stall-based MTU suggestion (`-mtu-auto-apply`), and DoH endpoint bootstrap with a documented pre-tunnel privacy tradeoff. See `docs/connection-recovery.md`.

New in 5.0.0: `-tun-dns-server-2` (secondary in-tunnel DNS), `-block-doh`, `-pre-tun-kill-switch` (opt-in, experimental), `-health-probe-budget` (2-30s, default 5), `-log-channel-events` (`sampled|all|off`), `-ssh-legacy-algorithms` (`on|off`, default on), and SSH public-key auth via `-ssh-key-file` (+ optional `-ssh-key-passphrase`; local only, never shared, passphrase stripped in session-only mode). Saved profiles are encrypted at rest (AES-256-GCM, key in the OS keyring) with plaintext migration; the editor/import session-only toggle keeps credentials off disk entirely. Favorites, groups, latency measurement, quality scoring and opt-in backup servers live in the profile library; tray, close policy, start-at-login and single-instance are in Settings. See `CHANGELOG.md`.

SSH mode carries TCP only: UDP is rejected in the TUN and SOCKS UDP ASSOCIATE is refused (reply code 7), so UDP never leaves outside the tunnel; UDP-only applications do not work in SSH mode and QUIC falls back to TCP where the application supports it. Use Xray mode for UDP — a UDP-over-TCP relay for SSH was evaluated and deferred because stock SSH servers provide no cooperating relay protocol. SOCKS failures return specific reply codes (refused, host/network unreachable, not allowed, timeout) so applications fail fast. Generated Xray configs use `domainStrategy: AsIs` with an explicit DNS section (the only domain rule is `geosite:private`, so local resolution of unmatched domains would only leak DNS) and a `policy` section with raised handshake/idle limits for lossy links. `scripts/fetch-cores.py` fails the build if `geosite.dat`/`geoip.dat` are missing from a core bundle. Subnets must stay inside private IPv4/ULA space and must not overlap existing interfaces or the upstream server. Interface readiness and disconnect cleanup use these configured addresses.

With split rules or LAN bypass, health checks verify proxy HTTPS, system DNS and owned IPv4/IPv6 capture routes. They allow the system public IP to differ from the proxy exit because direct rules can cause that deliberately. This check does not prove every application rule or IPv6 end-to-end connectivity. Profiles without split rules compare the system/proxy IPv4 exit after connect and after each reconnect; routine probes use the cheaper tunnel HTTPS/DNS/route checks for every profile.

The app displays the configured TLS verification policy and SSH trust method. A session-observed SSH key can be filled into the profile only after you explicitly confirm independent verification; saving then persists the fingerprint. Session-only first-key trust does not verify the initial server identity. Losing an elevated helper retains the activity log and restores local controls, reports cleanup as unverified, and requires fresh authorization on reconnect.

The macOS validation workflow checks native Intel builds and bundled-core schemas. Physical Windows/Linux/macOS elevation, routing, sleep/wake and network-switch checks remain required. Follow `docs/PLATFORM-ACCEPTANCE.md`; `scripts/acceptance_status.py` rejects missing evidence rather than treating untested devices as passed.

### Interactive Python push and build

Run `python3 scripts/push_and_build.py` from any directory. It asks for a branch (empty means `main`) and an `X.Y.Z` version. It checks out an existing local/remote branch or creates a new branch from your current commit, updates Cargo and desktop version metadata, commits **all** staged/unstaged/untracked files that Git does not ignore, pushes normally, then starts `rust-release.yml`. A changed `main` push uses the automatic trigger; custom branches and an unchanged `main` use manual dispatch. Requires Git, a configured Git author, and an existing `gh auth login` with repository/workflow access. No local Rust build is needed.

```sh
python3 scripts/push_and_build.py
python3 scripts/push_and_build.py --branch main --version 1.3.6 --dry-run
python3 scripts/push_and_build.py --branch main --version 1.3.6
python3 scripts/push_and_build.py --branch main --version 1.3.6 --release
```

Normal mode builds downloadable Actions artifacts. `--release` creates and atomically pushes the branch and a new `rust-vX.Y.Z` tag; the existing tag-triggered workflow builds and publishes the GitHub release. Existing tags are rejected, and pushes never force or reset your work. Manual dispatch requires the workflow to exist on the repository's default branch. If dispatch fails after a successful push, the script prints a retry command. `--dry-run` only validates local inputs and prints the intended operation; it does not change version files, branches or remote state.

### Faster GitHub builds

Rust dependency caches are separated by distribution/architecture, compiler and native dependency fingerprints. Core archive downloads use an explicit workspace cache on every OS and still undergo release-metadata SHA-256 verification on every restore. Windows additionally caches the installed OpenSSL headers/libraries and skips vcpkg installation on a complete exact-key hit, with binary packages retained as a fallback; vcpkg checks package ABI compatibility before reuse.

Ordinary Linux/Windows candidates use one `ci` Cargo profile for Clippy, tests and packaging: basic optimization, no debug symbols, no LTO, with debug assertions and overflow checks retained. This reuses dependency builds rather than building both debug and release dependencies for every preview. `rust-v*` tags still package the standard optimized release profile with ThinLTO. Local builders default to release; set `TUNNEL_CARGO_PROFILE=ci` for a candidate. The new profile starts a fresh Rust cache generation, avoiding old full-debug artifacts. The first run (or a compiler/native-dependency change) may still build from scratch. Main pushes no longer cause an extra manual build from the Python helper. Existing tests and per-distribution native package checks remain enabled; native dependency installation is retained rather than relying on an externally published container image.

### Profile diagnostics

Use the Diagnose profile action on a saved profile, or select a profile and choose Diagnose profile above the activity log. Preflight checks system DNS, TCP reachability, certificate dates and the saved TLS verification policy with bounded deadlines. It sends no login credentials and does not start cores or modify routes. Certificate inspection alone does not verify identity; compatibility mode is explicitly reported as unverified. HTTP CONNECT, custom payload, custom core config and REALITY profiles require live session diagnostics instead of a potentially misleading direct probe.

The dialog separately shows an existing connection snapshot, which may belong to a different profile. Authentication, protocol forwarding, proxy HTTPS and VPN routing still require connecting the intended profile; preflight is not a leak test. Export report downloads an allowlisted JSON report without profile names, arguments, credentials, paths or raw logs.

### Desktop notifications

Open **Settings > Notifications** to enable private native connection alerts, choose connection/problem categories and background-only delivery, and send a test notification. Settings persist between app launches. Windows and macOS use native system notifications; Linux uses the session notification service, including GNOME/KDE and Hyprland/niri with a running daemon such as mako, dunst or swaync. Alerts omit profile names, credentials and server addresses. See [notification setup and platform tests](docs/notifications.md).

macOS validation omits full debug symbols to reduce compile/link work and cache size. All existing tests, schema checks and package smoke tests remain enabled. New runs cancel outdated preview runs for the same branch; tagged releases are never cancelled by this concurrency setting. Actual GitHub timing improvements must be measured on subsequent runs; cold caches and release optimizations still cost time.

### Feature and service structure

Business behavior now lives under `src/features`, technical services under `src/infrastructure`, and HTTP/native entry adapters under `src/interfaces`. The desktop UI uses formatted feature controllers with a small startup script. Each module has a purpose comment. See [the project structure guide](docs/PROJECT-STRUCTURE.md) for the complete tree, feature ownership, safe extension points and UI loading rules. Existing public Rust paths, profile data and CLI/API contracts are preserved.

Manual release checking: [Update guide](docs/UPDATES.md).

Cloud upload and refresh: [Cloud profiles guide](docs/CLOUD.md).
