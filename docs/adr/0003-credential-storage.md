# ADR 0003: Credential storage

Status: accepted (documenting the shipped model). Date: 2026-12-15.

## Decision

Profile arguments — including credentials — are stored as readable JSON
in the user's local SQLite database with owner-only file permissions.
There is no vault password and no OS-keychain dependency for new
profiles. A one-time, explicitly confirmed cleanup removes old encrypted
profile records and the unused keychain item; it is irreversible and the
UI says so.

## Rationale and trade-offs

- The previous encrypted-vault design cost real users their profiles when
  keychain access broke across OS updates/machines, while protecting
  mainly against an attacker who already has the user's unlocked session
  — at which point the running app would decrypt on request anyway.
- Owner-only permissions plus OS account isolation are the stated
  boundary. Anyone who can read the database file can read the profiles;
  the README and UI must never claim otherwise.
- Sharing is explicit and separate: TN2/TN2P share codes/files, with
  optional password encryption for transfer, are how profiles move
  between machines. The Go-era database is not opened or migrated.

## Non-negotiable rules

- Never log passwords, UUIDs, private keys or complete connection links.
- Never embed secrets in desktop binaries or CI artifacts; build-time
  configuration is public values only (e.g. the cloud API URL).
- TLS certificates are verified by default and SSH host-key changes are
  rejected until the user reviews them; storage convenience never weakens
  transport identity checks.
- If encrypted-at-rest storage returns, it must be opt-in, recoverable
  (exportable share codes first), and must not repeat the silent-loss
  failure mode that motivated this ADR.

## Amendment (11.0.0): remembered first-use SSH keys

The fingerprint accepted by a first-use profile is stored in `app_settings`
under a hash of host and port, and enforced on later connections. Fingerprints
are public values. It is added at connect time only and is never written into a
profile or a share. A mismatch is a permanent identity failure; only an explicit
confirmation in the app forgets the old key.
