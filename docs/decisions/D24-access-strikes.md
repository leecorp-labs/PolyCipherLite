# D24. Access strikes

- **Stage:** 11 ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

- Rule: trying a table or column without the key is improper access,
  logged as a **security** event, not a warning.
- A strike is counted once per request when a logged-in user hits a role the
  grants do not give (`forbidden`), a column without its key
  (`policy.ErrNoAccess`, `no_key`), the SQL console without the `sql` grant,
  or a console query reading a table outside the user's read grants
  (`sql_denied` from a table read). Other console refusals (writes, PRAGMA,
  functions off the list), unknown tables and bad values are mistakes, not
  strikes. Each strike is audited as `access.strike` with user, address,
  table and the count.
- `PCLITE_STRIKE_LIMIT` (default 5; 0 = audit only) strikes inside
  `PCLITE_STRIKE_WINDOW` (default 15m) block the user: every session ends at
  once (keys wiped), `auth.blocked` is audited, and the marker
  `<users>/<user>.blocked` (mode 0600, time, address, table) keeps the block
  across restarts. If the marker cannot be written the block holds in
  memory and the audit says so.
- A blocked user gets `403 blocked` only after the right passphrase; a wrong
  one still answers `bad_login`, so the block reveals nothing to a guesser.
- Unblock is an administrative act on the local socket (same user, mode
  0600): `pclite user unblock --socket ... --name USER`, op `unblock`,
  audited as `auth.unblock` with its result; it clears the strikes too.
- Alerting is left to whatever reads the audit log (`severity: security`).
