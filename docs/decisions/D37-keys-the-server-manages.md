# D37. Keys the server manages

- **Stage:** 23 ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted (was proposal P21); replaces the key handling of
  [D35](D35-tables-created-at-run-time.md) and
  [D36](D36-user-administration-through-the-api.md)

Two products, two rules. The library is for developers: keys, purposes,
rotation and sharing are explicit there. The server `pclited` (a minimal
API and web console, to try storage, containers and resources) hides them:
nobody handles a key, not even an administrator, and no route or screen
names one.

- **User key pair.** A user keyring holds only an X25519 private key
  (purpose `user:x25519`), sealed as before with the user's passphrase and
  the instance pepper. The public key is in the user's grants, which the
  server authenticates.
- **Envelope.** The keys a user may use travel in `<user>.envelope`: a
  keyring sealed to the user's public key (ephemeral X25519, HKDF-SHA256,
  XChaCha20-Poly1305) and authenticated with the grants key, bound to the
  user's name. The open instance rewrites it whenever the grants change,
  from the server keyring, **without the user's passphrase**. Only the
  user's passphrase opens it. An envelope copied from another user, altered
  or sealed by another server refuses the login (`auth.envelope`).
- **What a user may open** is a grant: `decrypt`, a list of `"<table>"`
  (all of its encrypted columns) or `"<table>:<column>"` (one); tables of
  other databases are `"<db>.<table>"`. A grant that opens nothing is
  refused (`unknown_table`). Roles and keys stay two separate barriers.
- **Tables without passphrase.** Creating a table creates the keys of its
  encrypted columns in the reserved table `pcl_keys` of the same database:
  one row per creation, a keyring sealed under a key derived from the
  server keyring (label `pclited/table-keys`). The keyring file is never
  rewritten; the keys join the server keyring in memory when the database
  opens (`keyring.Import`). They are sealed, anchored and backed up with
  the data, useless without the server keyring.
- **Grant `tables`.** Creating tables is a grant of its own (`admin`
  includes it). The creator gets the `delete` role and the keys of the new
  table, in its files and its live sessions, with no new login.
- **Login.** The passphrase opens the private key, which opens the
  envelope; the envelope's keys are the session keyring. No envelope means
  no keys yet.
- **Migration.** A user keyring made before this decision (column keys, no
  private key) is migrated at its first login, while the passphrase is at
  hand: the tables of its keys join `decrypt`, the keys move to an
  envelope, the keyring keeps only a new private key. The keyring is
  written last, so a failed migration is audited and simply runs again.
- **`pclite user add`** drops `--purpose`; `--grant` takes `decrypt:<table>`,
  `decrypt:<table>:<column>` and `tables`. It reads only the keyring file,
  so keys of tables created at run time are given later through the API.
- **Routes.** `GET /v1/keys` is gone; `GET /v1/session` and `GET /v1/users`
  show `decrypt` (columns, never purposes) and `create_tables`; table
  creation takes no `server_passphrase`.
- **What stays.** Opening the instance needs the server passphrase (or the
  seal); a user's passphrase opens only that user's keys; nothing is
  readable from a copy of the files without them.
- **Limits.** The table keys in `pcl_keys` and the grants key both derive
  from the pepper key: rotating `server:pepper` invalidates them (it
  already invalidated every user). Revoking a decrypt grant drops the keys
  from the envelope, but a user who copied them keeps them; revoking now
  rotates the table ([D38](D38-key-rotation-of-run-time-tables.md)), so
  those copies stop opening new values. Moving a database to another server needs that server
  keyring.
