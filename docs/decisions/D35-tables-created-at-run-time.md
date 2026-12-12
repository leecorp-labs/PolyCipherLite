# D35. Tables created at run time

- **Stage:** 22 ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted; key handling replaced by
  [D37](D37-keys-the-server-manages.md) (no passphrase, keys in `pcl_keys`)

- An administrator (grant `admin`) creates a table through
  `POST /v1/[db/{db}/]tables` or the Tables tab of the web console: name,
  row key, automatic key, one key for the whole table, and columns
  (plain or encrypted, with an optional blind index).
- Definitions live in the reserved table `pcl_tables` of each database,
  next to the data: sealed, anchored and backed up with it. When a database
  opens, they are added to the tables of the policy file; the result is
  validated as one policy. Names starting with `pcl_` are reserved.
- (Replaced by D37.) Creating a table added the keys of its encrypted columns to the server
  keyring (`column:<table>.<column>`, or `table:<table>`; with the namespace
  of the database outside the main one) and writes the keyring back, sealed
  again. That needs the server passphrase (the sealed one when the seal is
  enabled), which the administrator types for each creation: the instance
  does not keep it, so a running server cannot rewrite its keyring by
  itself. It travels sealed for a one-time key (`POST /v1/admin/start`,
  use `pclited/admin/1`, bound to `table:<db>.<name>`), or in plain while
  `PCLITE_LOGIN_PLAINTEXT` is on. The passphrase is checked against the
  keyring file before anything changes.
- Order: keys and keyring first, then the definition and the table (the
  definition is removed again if the table cannot be created). A name that
  any SQLite table already uses is refused. The new policy replaces the
  running one at once; no restart.
- Access is still the user's: the administrator gives the table to users
  ([D36](D36-user-administration-through-the-api.md)). Since D37 the
  creator gets the delete role and the keys of the new table.
- Not covered: changing or dropping a table (stays a manual operation).
  Templates of tables and queries are stage 25.
