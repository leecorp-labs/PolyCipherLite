# D29. Revocation by access id

- **Stage:** 16 ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

- `pclite user add` writes a random access id in the user's grants (an
  authenticated file). `pclite user revoke --socket --name` (socket op
  `revoke`, local and same-user only) appends `<id> <user> <time>` to
  `<users>/revoked.list` (fsync), ends the user's sessions, and is audited
  as `auth.revoke` (security).
- The login checks the list after the passphrase, so only the user learns
  `403 revoked`; a wrong passphrase still answers `bad_login`. An unreadable
  list counts as revoked (fail closed).
- No key changes: the user's keyring file stays useless without the
  instance pepper. Rotate and re-encrypt ([D26](D26-key-retirement.md)) only when the user may hold
  keys outside the server. Recreating the user issues a new id. Grants made
  before the id existed cannot be revoked by id (`no_access_id`).
