# Support tiers

What "supported" means here: CI builds and tests it on a matching runner,
release artifacts are published for it, and regressions block a release.
"Best-effort" builds when the toolchain cooperates but does not block.
"Scripts-only" means a build script exists for a matching native host;
there is no CI or published artifact, and breakage is fixed when reported
with logs. Live VPN/TUN behaviour is never certified by CI alone — see
`docs/PLATFORM-ACCEPTANCE.md` for the on-device checks every tier needs.

| Platform | Tier | CI | Published artifact |
|---|---|---|---|
| macOS Apple Silicon (arm64), macOS 11+ | Supported | `macos-14`, release-profile `.app`, tests, GUI smoke (best-effort) | `.app` zip + SHA-256 + SBOM (validation workflow; see RELEASE.md for the publish path) |
| macOS Intel (x64), macOS 11+ | Supported | `macos-15-intel`, release-profile `.app`, tests | `.app` zip + SHA-256 + SBOM |
| Windows 10/11 x64 (WebView2) | Supported | `windows-2022`, tests, GUI smoke (best-effort) | Portable `.zip` + SHA-256 + SBOM |
| Ubuntu 24.04 x64 | Supported | Container build, native `.deb` install check, Xvfb GUI smoke | `.deb` + portable `.tar.gz` + SBOM |
| Ubuntu 24.04 arm64 | Supported | `ubuntu-24.04-arm` container build, native `.deb` install check | `.deb` + portable `.tar.gz` + SBOM |
| Fedora 44/45 x64 | Supported | Container build, native `.rpm` install check | `.rpm` + portable `.tar.gz` + SBOM |
| Arch Linux x64 (rolling at build time) | Supported | Container build, native package install check | `.pkg.tar.zst` + portable `.tar.gz` + SBOM |
| Other Linux distros / arm64 non-Ubuntu | Best-effort | — | Portable tarball may run if GTK 3 / WebKitGTK 4.1 / OpenSSL / D-Bus match; build locally with `scripts/build_for_linux.sh` |
| Windows arm64, 32-bit anything | Not provided | — | — |
| Electron shell (`desktop/`) | Deprecated, scripts-only | Node tests only | Not published; see `docs/adr/0001-shell-decision.md` |

## Uninstall and cleanup

TunnelNest installs no always-on daemon. The elevated helper runs only
while a full-device connection is up and exits with its parent lease, so
uninstalling while disconnected leaves no service behind. If you uninstall
while connected, disconnect first so TUN routes/DNS are torn down cleanly;
if the app is already gone, rebooting clears any leftover TUN interface
and routes on every platform.

- **Linux package**: `sudo apt remove tunnelnest` (or `dnf remove` /
  `pacman -R`). Removes `/usr/lib/tunnelnest`, the launcher, desktop entry
  and icon. User data stays (below) until you delete it.
- **Portable tarball / Windows zip / macOS `.app`**: delete the folder /
  app bundle. On macOS also remove it from Login Items if you added it.
- **User data** (profiles database, logs, settings): delete the
  TunnelNest data directory for your OS — `~/Library/Application Support/`
  on macOS, `%APPDATA%` on Windows, `~/.local/share/` / `~/.config/` on
  Linux (exact subfolder is shown in the app's saved-logs view). Deleting
  it permanently deletes saved profiles; export share codes first if you
  want them back. Old encrypted-vault cleanup, when offered in-app, is
  separate and irreversible by design.
- **Cores**: Xray/sing-box live beside the executable (or in the `.app`
  Resources) and are removed with it. Nothing is installed system-wide.

## Reporting a connection problem

Include the session log file (saved-logs view) and the stable
error code shown with the failure (`E-SSH-AUTH`, `E-TLS-TRUST`,
`E-HOSTKEY`, `E-TRANSPORT`, `E-DNS`, `E-TUN`, `E-CORE`,
`E-CONFIG`). Logs are redacted before they reach disk —
passwords, UUIDs, passphrases, private keys and complete share
links never appear — but they do contain server and forwarding
destination addresses, so review before sharing publicly. The
60-second heartbeat lines and the attempt/connection correlation
ids are the most useful part for diagnosing reconnects.
