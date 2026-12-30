# Release channels, signing, and rollback

## Channels

| Channel | Version shape | Tag | GitHub release | Update check |
|---|---|---|---|---|
| stable | `X.Y.Z` | `rust-vX.Y.Z` | Published, not prerelease | Offered to everyone |
| beta | `X.Y.Z-beta.N` (also `-rc.N`, `-alpha.N`) | `rust-vX.Y.Z-beta.N` | Published as **prerelease** | Never offered by the stable check; manual download only |
| dev | any of the above, unreleased | — | Manual workflow artifacts only, no release | Never |

`scripts/version.py` accepts both shapes and stamps Cargo, the lockfile
and the desktop package files together; `--check` verifies a tag matches.
`channel_for_version()` in that script is the single source for the
stable/beta split. The in-app update check compares numeric stable
versions against the latest stable GitHub release (prereleases are
excluded by GitHub's "latest" semantics and by the version comparison);
it is platform-aware in that it only ever links to the release page —
choosing the right per-platform artifact stays a human step until signed
auto-update exists. Do not point the stable check at beta tags.

Cutting a release: bump with `python3 scripts/version.py X.Y.Z`, commit,
tag `rust-vX.Y.Z`, push the tag. The publish job creates a draft, uploads
every artifact plus `SHA256SUMS.txt` and the CycloneDX SBOMs, attests
build provenance (`actions/attest-build-provenance`), then publishes.
A rerun resumes a draft; a published release is never overwritten.

## Signing and notarization runbook

Current state: **unsigned** (macOS ad-hoc). That is a known gap, not a
claim. The wiring to fail closed exists before the certificates do:

- Workflow input `require_signing` (manual runs) or repository variable
  `TUNNEL_REQUIRE_SIGNING=1` (tag publishes) makes the publish job fail
  with a clear message unless the signing secrets below are present.
  Default is off so the unsigned draft flow keeps working; **stable
  releases must turn it on once secrets exist**, and beta/dev may stay
  unsigned if the release notes say so plainly.
- `TUNNEL_REQUIRE_SIGNING=1` is also honoured by `desktop/signing.cjs`
  (Electron packaging path) with the same fail-closed rule.

Secrets to configure (names already referenced by the workflows/scripts):

- macOS Developer ID + notarization: `MAC_SIGN_IDENTITY`
  ("Developer ID Application: …"), `APPLE_API_KEY_PATH`,
  `APPLE_API_KEY_ID`, `APPLE_API_ISSUER` (App Store Connect API key).
  `scripts/package_macos.py` already codesigns with hardened runtime and
  timestamp when `MAC_SIGN_IDENTITY` is not `-`; notarization
  (`xcrun notarytool submit --wait`, then `xcrun stapler staple`) is the
  remaining step to wire into the macOS job once the key exists. Verify
  with `spctl --assess --type execute TunnelNest.app` on a clean Mac.
- Windows Authenticode: `WIN_CERT_PATH`, `WIN_CERT_PASSWORD` (or an
  Azure Trusted Signing equivalent). Sign `tunnel.exe` and the bundled
  cores before zipping; verify with `signtool verify /pa`.
- Never commit certificates, API keys or passwords; they live only in
  GitHub Actions secrets. Rotating a secret must not require a code change.

## Supply chain

- Cores are pinned in `scripts/core-pins.json` (Xray/sing-box versions;
  per-asset SHA-256 digests populated by
  `python3 scripts/fetch-cores.py --update-pins`). Downloads verify
  against GitHub release metadata always, and against the pinned digest
  when present — mismatch fails closed. Digests were populated
  2026-12-15 and release/macOS CI sets `TUNNEL_REQUIRE_CORE_PINS=1`, so
  a missing pin also fails closed.
- Rust is pinned by `rust-toolchain.toml`; bump it in its own PR.
- GitHub Actions are pinned to major versions. Exact SHAs were not
  resolvable offline when this was written and must not be invented;
  pinning by SHA from a networked machine is an open follow-up.
  Dependabot (`.github/dependabot.yml`) covers cargo, npm and actions.
- Every build emits a CycloneDX SBOM (`scripts/generate_sbom.py`) and the
  publish job attests provenance for all release assets.
- Lint gate (`.github/workflows/lint.yml`) runs `cargo fmt
  --check` and clippy with `-D warnings` on pull requests and
  pushes; `[lints.clippy] unwrap_used/expect_used = "warn"` in
  `Cargo.toml` (tests exempt via `clippy.toml`) is therefore
  effectively denying in CI, and production code currently has
  zero unwrap/expect. The macOS and release workflows run the
  same clippy gate with the desktop feature.
- Dependency audit (`.github/workflows/audit.yml`) is scheduled and
  **non-blocking** until the advisory baseline is triaged clean; then
  remove `continue-on-error` to make it a gate. Coverage
  (`.github/workflows/coverage.yml`) is likewise report-only with no
  floor until a baseline exists; after that, set a floor and expect
  changed lines to be covered.

## Rollback and database compatibility

- Rollback = install the previous release's artifact; there is no
  auto-update to unwind. Keep the previous `SHA256SUMS.txt` verification
  step — never roll back to an unverified binary.
- The profile database is additive-migrated: new fields carry serde
  defaults so older builds still parse profile JSON, and the schema
  version only moves forward with a migration that older builds tolerate
  or refuse cleanly. Before a release that changes persistence, test:
  upgrade with existing profiles, downgrade to the previous release, and
  confirm profiles still load (or the old build refuses with a clear
  error rather than corrupting data). Record the result in the release
  notes. Share codes (TN1/TN2/TN2P) remain import-compatible across
  rollback; that is the escape hatch if a database ever cannot downgrade.
- Beta builds may contain migrations that stable has not shipped; warn in
  beta notes to export share codes before testing on a real profile set.
