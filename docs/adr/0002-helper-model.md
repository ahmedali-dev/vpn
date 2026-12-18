# ADR 0002: Elevated helper model

Status: accepted (documenting the shipped model). Date: 2026-12-15.

## Decision

Full-device (TUN) mode needs privilege; the app does not run elevated.
Instead, the unprivileged app starts a small elevated helper through the
OS authorization prompt. The helper:

- exposes only the networking endpoints TUN setup/teardown needs
  (allowlisted routes, same loopback token discipline as the control API);
- is bound to a parent lease: when the app exits or the lease expires,
  the helper stops and tears down routes/DNS it installed;
- never sees profile credentials beyond what route installation requires,
  and never logs secrets, UUIDs or complete connection links;
- fails closed: if the helper dies mid-connection, TUN capture stays
  installed (traffic blocked, not direct) until reconnect or explicit
  disconnect, per the reliability plan.

Profiles, the window and the control service always run as the normal
user. CLI/browser mode uses the same authenticated loopback API and the
same helper path; there is no second, weaker privilege route.

## Consequences

- No always-on daemon, no setuid binary, nothing to uninstall beyond the
  app itself (see `docs/SUPPORT.md` cleanup notes).
- Every platform's authorization prompt and route cleanup need on-device
  acceptance testing; CI cannot certify them
  (`docs/PLATFORM-ACCEPTANCE.md`).
- Any new helper endpoint is a security review item: it must justify why
  the unprivileged app cannot do the work itself.
