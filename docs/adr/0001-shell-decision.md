# ADR 0001: Tauri is the only desktop shell; Electron is deprecated

Status: accepted (Phase 0). Date: 2026-12-15.

## Decision

The Tauri 2 shell embedded in the Rust binary is the only supported
desktop shell. The Electron shell in `desktop/` is **deprecated**: it
keeps building and its Node tests keep running, but no new features land
there, it is not published, and support questions are answered with
"please use the native build".

## Why not delete Electron now

Deletion was considered and deferred, deliberately:

- `desktop/ui/` is shared: the Tauri window embeds the same HTML/CSS/JS,
  and the Node test suite (`desktop/*.test.cjs`) is currently the fastest
  regression net for that UI. Deleting the shell must not delete the tests.
- `desktop/package.json` / `package-lock.json` carry the version stamp
  `scripts/version.py` maintains and the npm audit/SBOM surface; removing
  them is a coordinated change across release tooling.
- Packaging scripts and signing helpers (`desktop/signing.cjs`,
  `desktop/package.cjs`) still document the signing contract the native
  pipeline is adopting (see `docs/RELEASE.md`).

## Removal plan (when scheduled)

1. Move UI tests to run without Electron installed (they already test
   source/DOM logic, not the Electron runtime, in most cases).
2. Drop `electron` / `@electron/packager` from `desktop/package.json`,
   regenerate the lockfile, and update SBOM/audit expectations.
3. Remove `desktop/main.cjs`, `preload.cjs`, `package.cjs`, `startup.cjs`
   and their tests; keep `desktop/ui/` and `tauri-bridge.js`.
4. Update README, `docs/SUPPORT.md`, and `scripts/version.py` version
   stamping in the same change; verify a full release build per platform.

Until that change lands, treat Electron code as frozen compatibility
surface: security fixes only.
