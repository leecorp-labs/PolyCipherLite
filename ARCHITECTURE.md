# Architecture

## Overview

PolyCipherLite wraps SQLite with independent encryption layers. SQLite itself
never encrypts anything: all cryptography runs in Go, at two points of the flow.

```
application value
   │  [value layer: AEAD in Go]  → column / cell / row blob
   ▼
SQL  → SQLite engine (WASM, plaintext pages in its memory)
   │  page write / read
   ▼
[file layer: VFS in Go]  → encrypted pages on disk (.db, -wal, -journal)
```

## Components

| Package | Responsibility |
|---|---|
| `keyring/` (done) | Data keys per purpose, rotation, sealing under a KEK (D6) |
| `aeadvfs/` (done) | File layer: VFS with authenticated encryption per page (D7) |
| `codec/` (column, cell and table done) | Value layer: column, cell and row AEAD, header (version + key id), blind index (D10) |
| `internal/aeadcache/` | One AEAD per key id of a purpose, shared by `aeadvfs` and `codec` |
| `policy/` (done) | `database/sql` wrapper applying a declared per-table policy (D12) |
| `cmd/pclite/`, `internal/cli/`, `locales/` (done) | Command-line tool and its texts (D14) |
| `server/` (9a-12 done) | API server `pclited`, separate Go module (D15-D25, D27-D30, D33); library stage 13 in D26 |

## Decisions

### D1. SQLite driver: `ncruces/go-sqlite3`
- Pure Go (SQLite compiled to WASM, run by wazero): static binaries, easy
  cross-compilation, minimal images.
- Public VFS API in Go: the file layer is written and tested in Go, without
  maintaining a C fork such as SQLCipher.
- Costs: WASM start-up cost, only bundled extensions, single main maintainer.
- **Confirmed by the stage 1 spike** (`internal/filespike`, ncruces v0.38.1,
  Xeon Gold 6138, WAL mode, `docker compose run --rm --build bench`):

  | Operation | plain | adiantum | xts | SQLCipher 4.4.2 (cgo) |
  |---|---|---|---|---|
  | 100 inserts in one transaction | 0.71 ms | 3.20 ms | 3.09 ms | 3.44 ms |
  | Primary-key lookup (10k rows, cached) | 12.2 µs | 12.5 µs | 13.5 µs | 12.2 µs |

  Encryption costs about 4.5x on writes and is negligible on cached reads;
  the pure-Go VFSs match SQLCipher. Caveat: the only maintained Go binding
  found bundles an old SQLCipher (2020), so the comparison is indicative.
- Absolute numbers vary a lot between runs on the shared build host; compare
  only within one run. Stage 3 run (same workloads):

  | Operation | plain | adiantum | xts | aeadvfs | SQLCipher |
  |---|---|---|---|---|---|
  | 100 inserts in one transaction | 0.65 ms | 0.98 ms | 2.03 ms | 1.14 ms | 0.92 ms |
  | Primary-key lookup (cached) | 11.3 µs | 11.7 µs | 12.7 µs | 12.7 µs | 11.3 µs |

### D1.1 Spike findings (stage 1)
- **No plaintext on disk** with `adiantum` or `xts`: database file, WAL,
  `-shm` and rollback journal, including free pages of deleted rows and
  index pages. Baseline tests prove the scanner finds them without encryption.
- **Wrong key or missing VFS**: reads fail.
- **Backups**: the online backup API stays encrypted only when the target URI
  names the encrypting VFS and a key; a plain target receives plaintext.
  `VACUUM INTO` does not honor those URI parameters and fails.
- **Rollback is not detected**: an older copy of the file is accepted silently.
- **Tampering**: with `xts`, flipping one byte of a stored value returns an
  altered value with no error and `integrity_check` reports `ok`. With
  `adiantum` the whole page is garbled and SQLite reports corruption, which is
  detection by accident, not by design.
- Per-database keys work for attached files (`PRAGMA <schema>.hexkey`), which
  supports table isolation via `ATTACH` (stage 5).
- Consequence: the own VFS with per-page AEAD (stage 3) is required for
  integrity; until then `adiantum` is the preferred stock VFS.

### D2. No fork of the driver
The project is its own module and depends on `ncruces/go-sqlite3` as a normal
dependency. A fork is considered only if a required hook is missing.

### D3. Value layer on `golang.org/x/crypto`
AEAD (XChaCha20-Poly1305 / AES-GCM), Argon2id and HKDF from `x/crypto`,
combined with the project keyring. Tink was considered and not adopted
(heavy dependency).

### D4. Value layer is driver-independent
Value encryption only handles bytes, so it works with any driver. Together
with an export/import tool (stage 7), this keeps the file format choice
reversible.

### D5. Library errors are part of the API
The library exports sentinel errors (e.g. `ErrTampered`, `ErrWrongKey`) and
does not log. Translated user-facing messages belong to the application or to
the API server (`server/locales/`).

### D6. Keyring: envelope encryption with versioned data keys (stage 2)
- One list of random 256-bit data keys per purpose (`file:main`,
  `column:users.email`...). `Rotate` appends a key and makes it active; old
  keys stay for decryption. Ciphertexts must store the key id.
- Sealed format (JSON v1): a random data key encrypts the key list with
  XChaCha20-Poly1305; the KEK wraps that data key. The header (format,
  version, KEK kind and Argon2id parameters/salt) is associated data of both
  steps, so any change fails with `ErrWrongKey`.
- KEK sources: passphrase (Argon2id, RFC 9106 defaults, bounded parameters so
  a crafted file cannot force an expensive derivation) or any `Wrapper`
  (KMS/HSM). KEK rotation = open with the old KEK, seal with the new one.
- Data keys are always random, never derived from the passphrase: the same
  passphrase on two keyrings gives different keys and salts. `Open` rejects a
  payload that repeats key material under two ids or purposes (`ErrFormat`).
- Subkeys per use come from `Key.Derive` (HKDF-SHA256 bound to the purpose).
- Audit: `WithObserver` receives every rotate, seal and open, including
  failures. Events never carry key material.
- `WithPepper` (stage 9b): the passphrase KEK becomes HMAC-SHA-256(pepper,
  Argon2id(passphrase)); the header records (authenticated) that a pepper is
  needed. Without it opening fails with `ErrPepperRequired`; a caller with a
  pepper refuses keyrings sealed without one, so whoever writes the keyring
  store cannot plant a keyring under a passphrase of their choice.
- Storage of the sealed bytes is the application's choice.

### D7. File layer: `aeadvfs` (stage 3)
- Two layers from one keyring purpose. Page images of the main database, WAL
  and rollback journal are sealed with XChaCha20-Poly1305 in the 44 bytes
  SQLite reserves per page (`ciphertext | tag 16 | nonce 24 | key id 4`).
  Below, the stock Adiantum VFS of ncruces encrypts whole files, headers
  included, and handles partial-block writes and their locking.
- Associated data: format tag, file kind, offset and key id, so pages cannot
  be moved, swapped between kinds of file or relabeled.
- Page size fixed at 4096. `Setup`/`Open` set the reserved bytes on a new
  database (one VACUUM); writing page 1 without them is refused, so SQLite
  can never store data where the tag goes.
- Reads: an altered page in the database, or a WAL/journal page read
  normally, fails with `IOERR_DATA`. A whole WAL frame read (recovery or
  checksum rewrite) that fails authentication or is cut returns random bytes
  instead: SQLite's frame checksum rejects it and recovery stops there, so a
  torn tail after a crash does not prevent opening, and no chosen content can
  be injected.
- SQLite splits the write of a WAL padding frame at the sync point
  (`synchronous=FULL`); the first part is held until the page is complete.
- Rotation: pages are sealed with the active key and opened with the key id
  they carry; `VACUUM` re-seals every page. The Adiantum layer uses key id 1.
- Rejected: larger physical pages (offset translation, read-modify-write in
  the WAL and journal, torn blocks failing authentication) and a hash chain
  between pages (see PROPOSALS P4).
- Limits: a page replaced by an older valid version of itself is accepted
  by the VFS (the anchor, D8, detects it); temporary files get only the Adiantum layer, with random keys; use
  one purpose per database file; WAL/journal frame metadata is protected by
  the Adiantum layer only.

### D8. Integrity anchor (stage 3.1)
- `ComputeAnchor` checkpoints the WAL, takes the write lock and, through an
  internal `PRAGMA pcl_anchor` served by the VFS, reads every page, checks it
  and computes HMAC-SHA-512 (key derived from key id 1) over each page's key
  id and tag, then the page count. Each page write gets a new random nonce, so
  its tag changes: any older version of any page changes the anchor.
- If other connections commit while it runs, it retries, then returns
  `ErrAnchorBusy`. `VerifyAnchor` compares in constant time and returns
  `ErrAnchorMismatch`.
- The anchor lives outside the database (e.g. next to the sealed keyring).
  The database and the anchor store are two separate durable stores, so they
  are updated in two phases, one write batch at a time (SQLite already
  serializes writers):
  1. on open, `VerifyAnchor` with the stored anchor;
  2. before a write batch, record "in transition" in the anchor store;
  3. commit the batch, `ComputeAnchor`, store it, clear "in transition".

  After a crash, SQLite recovery leaves the database either before or after
  the batch in transition. On open with "in transition" set: if the stored
  anchor matches, the batch was lost; otherwise the batch landed and the
  anchor is recomputed. Only that batch is unverifiable; every earlier state
  stays protected. Zero-window variant: PROPOSALS P4b.
- Cost: one full read of the file per call (about 1 s per GiB).

### D9. Backup and restore (stage 3.2)
- Restoring the whole storage to an older copy cannot be told apart from an
  attack by code alone: no memory survives outside the storage. It is a
  declared operation instead (NON-GOALS, 2026-11-30).
- `Backup` copies the database with SQLite's online backup API into a file
  sealed by the same VFS and returns the anchor of the copy, stored with it.
- `Restore` is one call: it checks the backup against that anchor (refusing a
  tampered, swapped or missing file before touching the database), restores
  it and returns the new anchor of the database, which replaces the stored
  one. A database is never left restored but not re-anchored.
- Both emit an `Event` (also on failure) through `BackupOptions.Audit`.
- Limits: the backup is read twice (check, then copy); keep backups where
  only the operator can write. Restore needs exclusive use of the database.
- A command-line tool for the same operation is future work.
- Restore over a damaged file (2026-12-03): the in-place restore needs
  SQLite to read the old pages and stops at a damaged one; `pclite restore
  --replace` (server stopped) checks the backup against its anchor first,
  renames the damaged files to `<db>.damaged-<UTC time>` (never deletes
  them) and restores into a new database.

### D10. Column and cell encryption: `codec` (stage 4)
- One `Column` per table and column, keys from the purpose
  `column:<table>.<column>`; encryption happens in the application, before
  SQL, so SQLite and the file layer only see ciphertext.
- Sealed value: `"PC" | version | key id (4) | nonce (24) | ciphertext | tag
  (16)`, 47 bytes of overhead, XChaCha20-Poly1305 with a random nonce (equal
  values give different ciphertexts).
- Associated data: length-prefixed table, column and row key (e.g. the
  primary key), then the key id. A value moved to another row, column, table
  or keyring fails with `ErrTampered`; a malformed one with `ErrFormat`.
- A cell is a value of a column encrypted selectively; `IsSealed` tells
  sealed cells from plaintext ones (without authenticating).
- Rotation: values decrypt with the key id they carry; `Reencrypt` moves a
  value to the active key and reports whether it changed (lazy migration).
- `BlindIndex`: HMAC-SHA-256 keyed from key id 1 of the column, for equality
  search in its own indexed column; stable across rotations, and it reveals
  which rows hold equal values. Deterministic encryption (AES-SIV) was not
  adopted: `x/crypto` has none, and the blind index keeps the value itself
  randomized.
- Limits: the row key must not change after the value is written (re-encrypt
  on change); ORDER BY, LIKE and range queries on encrypted columns are not
  possible.

### D11. Table encryption: `codec.Table` (stage 5)
- One key for every column of a table, purpose `table:<name>`; one rotation
  covers the whole table. `Table.Column(name)` returns a `Column` sharing that
  key; the column name stays in the associated data and in the blind-index
  key label, so values cannot move between columns and equal values in two
  columns get different indexes.
- Row-as-blob is a non-goal (NON-GOALS, 2026-12-03); another file attached
  with ATTACH is D31.

### D12. SQL wrapper with a declared policy: `policy` (stage 6)
- A `Policy` lists tables: plaintext row key, encrypted columns (per-column
  key or `TableKey`), optional blind-index column per encrypted column.
  `Validate` restricts identifiers to `[a-z][a-z0-9_]`, so SQL is built only
  from validated, quoted names; every value is a bound parameter.
- `Insert`, `Get`, `FindBy`, `Update`, `Delete` and `CreateTables` take plain
  Go values (string, []byte, integers, float64, bool, time.Time, nil); a
  one-byte type tag keeps the type through encryption and separates the
  blind index of `7` from that of `"7"`. `FindBy` confirms index matches
  after decryption. NULL stays NULL (visible as such; NON-GOALS).
- Access is the keyring: `New(db, policy, keyring)` builds codecs only for
  the purposes the keyring holds. An encrypted column without a key can be
  neither read nor written (`ErrNoAccess`), and each refusal is reported to
  `WithAudit`. `Readable` tells the caller in advance.
- Multiple users: each user gets a keyring from `keyring.Share` with only
  the purposes they may use, sealed with their own passphrase; the same
  database serves every user, each seeing only their columns. Revocation in
  the library = rotate the purpose and re-encrypt, since shared copies keep
  their keys; the server will revoke per-user access ids first (PROPOSALS P9).
- The row key is the relational key (the primary key value) bound into the
  associated data; it is not a cryptographic key. Changing it would orphan
  the row's encrypted values, so `Update` refuses it.
- `AutoIncrement` tables (`INTEGER PRIMARY KEY AUTOINCREMENT`): `Insert`
  without a key inserts the plaintext columns, reads the key SQLite assigned,
  seals the encrypted columns with it and writes them, in one transaction; a
  refusal or error leaves no row.

### D13. Export and import (stage 7a)
- `Export` copies the database to a new file through another VFS
  registration (another keyring purpose: a re-key, "changing tracks") and
  returns the copy's anchor. A plaintext target (plain SQLite) needs
  `AllowPlaintext`; otherwise it is refused before anything is written. The
  target must not exist.
- `Import` replaces the database with a file read through another
  registration, or a plain SQLite file. A plain file has no reserved bytes,
  so a temporary copy next to it is rewritten (page size 4096, 44 reserved
  bytes, VACUUM) and removed; the source is never modified. It re-anchors.
- Operations with an unencrypted file set `Event.Insecure`, to be logged as
  security events (PROPOSALS P11). Values sealed by `codec` stay sealed:
  only the file layer changes.

### D14. Command-line tool `pclite` (stage 7b)
- `cmd/pclite` (entry) and `internal/cli` (commands, testable): `keyring
  init | rotate | share`, `anchor`, `verify`, `backup`, `restore`, `export`,
  `import`, each one library call. Keyrings, anchors (`<file>.anchor`) and
  backups are files written atomically with mode 0600; existing targets are
  never overwritten (except the database anchor, replaced by design).
- Passphrases: terminal without echo by default, or `--passphrase-fd N`, one
  per line (0 = stdin, for automation). Never arguments or environment.
- Audit: JSON lines (`--audit FILE`, default stderr); failed and insecure
  operations have severity `security`. Plaintext export prints "no seal" then
  "no key" warnings first (PROPOSALS P11).
- Texts in `locales/en.json` and `locales/pt-BR.json`, embedded; language
  from `PCLITE_LANG` or `LANG`.
- Final image (last Dockerfile stage): `scratch` with the static binary, the
  UBI 10 micro release files (`os-release`, `redhat-release`, product
  certificate, pinned tag), user 65532, entrypoint `/pclite`, data in the
  `/data` volume. No shell or package manager: `docker exec ... sh` fails.
  13 MB. UBI micro itself was not used: it ships bash and coreutils.

### D15. API server skeleton `pclited` (stage 9a)
- Separate Go module `server/` (`replace` to the library at `../`), binary
  `pclited`, own image (`scratch` + UBI 10 release files, user 65532, no
  shell, 10 MB) and Compose service with the `pclited-data` volume.
- Configuration from environment values, paths and settings only
  (`PCLITE_SERVER_ADDR`, `PCLITE_TLS_CERT`, `PCLITE_TLS_KEY`,
  `PCLITE_TLS_CLIENT_CA`, `PCLITE_AUDIT_FILE`, `PCLITE_LANG`).
- TLS 1.3 only; with `PCLITE_TLS_CLIENT_CA`, mutual TLS: only clients with a
  certificate from that CA (the reverse proxy) connect. The proxy re-encrypts
  to the server and verifies its certificate.
- HTTP: stdlib `ServeMux`; `/healthz` (process alive) and `/readyz` (503
  until the instance is open, stage 9b). Every response is JSON in the
  client's language (`Accept-Language`, texts in `server/locales/`), with
  protective headers (CSP `default-src 'none'`, no-store, nosniff, frame
  deny, HSTS) and a 1 MiB body limit; other methods get a JSON 405. Server
  timeouts on headers, reads, writes and idle connections.
- `internal/harden` at start (no core dumps, non-dumpable); audit log as JSON
  lines (`server.start`, `server.stop`).

### D16. Instance opening (stage 9b)
- `pclited` opens the instance before serving: the server keyring (purposes
  `file:<db>` and `server:pepper`), the database through `aeadvfs` (WAL,
  `temp_store=memory`) and, if `PCLITE_DB_ANCHOR` is set, `VerifyAnchor`;
  any failure stops the server and is audited as a security event. `/readyz`
  answers 200 only once the instance is open.
- Without the seal, the server keyring passphrase comes from a file that must
  not be readable by group or others (`pclite passfile` writes it with mode
  0600); the seal (PROPOSALS P6) will replace the file by typing.
- The pepper of user keyrings is derived from the `server:pepper` key; it
  exists only in the memory of an open instance and is wiped on close.

### D17. Users and login (stage 9c)
- A user is `<users>/<name>.keyring`: the purposes granted from the server
  keyring (`keyring.Share`), sealed with the user's passphrase and the
  instance pepper (`pclite user add`). Names are validated
  (`internal/serverkeys`), so they never form a path.
- `POST /v1/login` (`user`, `passphrase`): checks, in order, the attempts of
  the address (20 per minute), the failures of the user (5 per 15 minutes
  lock it), a free key-derivation slot (4 at once) and only then Argon2id.
  Unknown users open a decoy keyring of the same cost and get the same
  answer as wrong passphrases. Success returns a random 32-byte token; the
  server keeps only its SHA-256.
- Sessions hold the user keyring in memory only; they end after the idle
  time (`PCLITE_SESSION_TTL`, default 15 min), 8 h after login, on
  `POST /v1/logout` or on shutdown, and their keys are wiped. `GET
  /v1/session` returns the user, expiry and purposes.
- `X-Forwarded-For` is honored only from a client with a verified
  certificate (the proxy under mTLS); otherwise it could be forged to dodge
  the per-address limit.
- Every attempt, lockout, logout and expiry is audited with user and
  address; failures are security events (first step of PROPOSALS P10).

### D18. Table resources (stage 9d)
- Routes (`/v1/tables/{table}/...`): `GET rows/{key}?columns=`, `POST rows`,
  `PATCH rows/{key}`, `DELETE rows/{key}`, `POST find` (`column`, `value`,
  `columns`, `limit` up to 200, `cursor`; answer `{"items", "next"}`). The
  tables and their encryption come from `PCLITE_POLICY_FILE` (a JSON
  `policy.Policy`), created when the instance opens. Never generic SQL.
- Fine-grained access (user decision): the **grant** says what a user may do
  on a table (`read` < `write` < `delete`, each includes the previous), the
  **keyring** says which encrypted columns the user can decrypt. Grants live
  in `<user>.grants`, authenticated with an HMAC key derived from the server
  keyring (`pclite user add --grant table:role`); an edited, foreign or
  other-server file refuses the login (`auth.grants` audit event).
- Errors: `{"error": {"code", "message"}}`, stable codes (`unknown_table`
  404, `forbidden` 403 for a missing role, `no_key` 403 for a missing key,
  `not_found`, `bad_value`, `unknown_column`, `integrity` 500...) and a
  message in the client's language. 403 only for access actually denied.
- Values: JSON strings, whole numbers (int64), other numbers (float64),
  booleans and null; bytes answer as base64, times as RFC 3339. Row keys in
  the URL are integers for `AutoIncrement` tables, text otherwise.
- Every data access is audited (user, address, table, key or column, never
  values); refusals are security events.

### D19. Read-only SQL console (stage 9e)
- User decision (2026-11-30), an exception to "never generic SQL" limited to
  reading: `POST /v1/sql` (`query`, `limit` up to 1000) for sessions with the
  `sql` grant (`pclite user add --grant ...,sql`), and `pclite sql`, a client
  that logs in, queries, prints a table and logs out.
- Runs on a second pool of the same database opened with `query_only`. An
  SQLite authorizer allows only SELECT, CTEs, reading the policy tables the
  session has `read` on, and a list of plain functions; writes, PRAGMA,
  ATTACH, schema tables and other functions are denied (`sql_denied`). SQLite
  reports a denied function as a plain error, so the authorizer records any
  denial itself. One statement per request (`sql_multiple`), 8 KiB, 5 s.
- Sealed columns are decrypted after SQL, outside SQLite, with the session
  keyring (`policy.DB.Open`), only when the result also has the row key of
  their table (column origin metadata); otherwise, or without the key, the
  cell is `{"encrypted": true}`. Plaintext never enters the SQL engine.
- The query text is audited (clipped to 2000 bytes), never the results.

### D20. Sealed start and local unseal (stage 10a)
- `PCLITE_SEAL=on`: `pclited` starts sealed. TLS and `/healthz` answer;
  every route that needs the instance answers `not_ready` (503), and
  `/readyz` 503. `off` (default) opens from the passphrase file as in D16.
- `internal/gate` holds the open state (`state.Runtime`: logins, database
  pools, policy). `Unseal` opens the instance with the passphrase given at
  run time; `Seal` ends every session, closes the database and wipes keys,
  pepper and grants key. The open state exists only in memory: a restart is
  sealed again. The API reads the current state per request.
- Local channel: a Unix socket in the server's volume (`PCLITE_UNSEAL_SOCKET`,
  mode 0600) that also checks the peer's user id (SO_PEERCRED) against the
  server's; one JSON line per connection (`unseal`, `seal`, `status`).
  `pclite unseal --socket` / `pclite seal --socket` use it.
- After each failure the gate refuses new attempts for 1 s, then 2 s, 4 s...
  up to 5 minutes; success resets. Every attempt and every seal is audited
  (`seal.unseal`, `seal.seal`, `seal.socket`).

### D21. Remote unseal (stage 10b)
- In sealed mode only: `POST /v1/unseal/start` returns a session id and a
  one-time X25519 public key (60 s, at most 16 pending); `POST /v1/unseal`
  takes `id`, the client public key, a nonce and the AES-256-GCM ciphertext
  of the passphrase. Key = HKDF-SHA-256(X25519 secret, salt = id, info
  `pclited/unseal/1`); AAD = id (`internal/unsealx`, reproducible with
  WebCrypto for the future portal). The passphrase never travels in
  plaintext inside TLS, so a TLS-terminating proxy does not see it.
- A session is consumed by its first use, even a failed one (no replay);
  the gate's growing delay and audit apply as for the socket
  (`seal.exchange` for invalid messages). `pclite unseal --server URL`
  speaks the same protocol.
- Errors: `already_open` 409, `wait` 429, `bad_passphrase` 401,
  `bad_exchange` 400, `busy` 503.

### D22. Permanent seal (stage 10c)
- User rule: once enabled, the seal cannot be undone by configuration.
  Enabling it (`pclite seal --enable --socket`, or the first typed opening
  with `PCLITE_SEAL=on`) re-seals the server keyring under the sealed
  passphrase, adds the purpose `server:sealed` inside it and writes the
  marker `<keyring>.sealed`. Both files are written atomically.
- Enforcement is cryptographic: the old passphrase no longer opens the
  keyring, and a keyring carrying `server:sealed` refuses to open from a
  file (`ErrSealedKeyring`) even with the right passphrase, so the sealed
  passphrase is always typed. Removing the marker file only changes how the
  server starts; it does not reopen the file path.
- Start: sealed when `PCLITE_SEAL=on`, when the marker exists or when there is
  no passphrase file; otherwise the file is tried, and a sealed keyring or a
  wrong passphrase leaves the server sealed and waiting instead of stopping.
  The unseal socket and routes are always available.
- Enabling while the instance runs open closes it at once (sessions ended,
  keys wiped). There is no "disable": turning the seal off again would need a
  new decision.

### D23. Login exchange (stage 10d)
- User rule: the web login protects the passphrase the same way as the
  remote unseal. `POST /v1/login/start` hands out a one-time X25519 key
  (pool of 256, 60 s, at most 20 starts per address per minute);
  `POST /v1/login` takes `{user, id, public_key, nonce, ciphertext}`.
- `internal/unsealx` now names the use in the HKDF info (`pclited/unseal/1`,
  `pclited/login/1`) and binds the user in the AAD (`id 0x00 user`): a login
  message opens for no other user and never as an unseal, and vice versa.
  Each exchange is consumed by its first use, even a failed one.
- After the exchange the login is the same as before (limits before Argon2id,
  decoy, grants, audit `auth.login`); a bad exchange is audited too and
  answers `bad_login_exchange` without touching the per-user counter (no key
  derivation runs).
- The plain passphrase (the old format) stays accepted by default;
  `PCLITE_LOGIN_PLAINTEXT=off` refuses it (`403 login_plaintext_off`) and
  leaves only the exchange. The default is meant to flip to `off` later. A
  request with both forms is invalid.
- `pclite sql` uses the exchange; the CLI and the server share the pending
  pool type `unsealx.Pool`.

### D24. Access strikes (stage 11, approved P10)
- User rule: trying a table or column without the key is improper access,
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

### D25. Backup modes by seal (stage 12, approved P11)
- `pclite backup` picks the mode from the keyring. With the seal enabled
  (the keyring carries `server:sealed`) the copy is re-encrypted with the
  seal key (an export to that purpose), so making and restoring it needs
  the sealed keyring, opened with the sealed passphrase. The file
  `<backup>.sealed` marks the mode; `<backup>.anchor` is written as always.
  Audited as `backup.sealed`.
- Without the seal the backup keeps the database key (`aeadvfs.Backup`, D9).
- `pclite restore` follows the marker: a seal-key backup is checked against
  its anchor under the seal key, then imported (re-encrypted with the
  database key) and re-anchored (`restore.sealed`); a keyring without the
  seal refuses it.
- Plaintext stays `export --insecure-plaintext` only: two warnings ("no
  seal", then "no key") and an insecure audit record; refused outright when
  the seal is enabled.

### D26. Key retirement (stage 13, approved P3)
- `keyring.Retire(purpose, id)` removes an old key (never the active one)
  and emits `retire`; ids may then have gaps. The keyring cannot know
  whether data still uses the key, so the proof comes from the data:
  - file layer: `aeadvfs.KeyUsage` checkpoints and counts the key id of
    every page (PRAGMA `pcl_key_usage`, under the write lock);
    `aeadvfs.Rekey` runs VACUUM so every page is sealed again with the
    active key, and returns the new anchor;
  - value layer: `policy.DB.KeyUsage` reads the key id in each sealed
    cell (readable without the key); `policy.DB.Reencrypt` seals again,
    one transaction per table, the cells under older keys;
    `policy.DB.CheckRetire` refuses a key still in use.
- Key 1 is a derivation root and stays: of a file purpose it derives the
  anchor key; of a column or table purpose with a blind index it derives the
  index key. Purposes outside `file:`, `column:` and `table:` (for example
  `server:*`) cannot be proven unused and are refused by the CLI.
- `pclite rekey [--policy]` and `pclite keyring retire --id` (with `--db`,
  and `--policy --db-purpose` for value keys) wrap the flow; the keyring
  file is sealed again under the same passphrase.
- Limits: copies made earlier (user keyrings from `Share`, old sealed
  files, backups) keep the key; re-share or re-issue them. In WAL mode the
  checkpoint already re-seals the pages it copies with the active key.
  `Reencrypt` holds the changes of one table in memory.

### D27. Web SQL console (stage 14, approved P12)
- `pclited` serves `/console/` (`PCLITE_WEB_CONSOLE`, default on): one page,
  `console.js`, `exchange.js` and `console.css`, written for the project and
  embedded in the binary (`server/internal/web`); no library, no CDN, no
  inline script or style. CSP: only this server for scripts, styles and
  API calls; no frames, no forms posting elsewhere.
- The page is just another API client: login, `/v1/session`, `/v1/sql`,
  `/v1/logout`, with the same grants, limits, strikes and audit. The session
  token lives only in the page's memory (no cookie, no storage); every value
  is written with `textContent`. Sealed cells the user cannot open show the
  `[encrypted]` marker.
- Login uses the one-time exchange of D23 in the browser (WebCrypto X25519,
  HKDF-SHA-256, AES-256-GCM). A browser without X25519 falls back to the
  plain login, which works only while `PCLITE_LOGIN_PLAINTEXT=on`.
- Texts come from the `web.*` keys of the server locales
  (`/console/texts.json`, in the client's language).
- The Compose service `webtest` (Node) checks `exchange.js` against a vector
  sealed by the Go code (`testdata/vector.json`, written with
  `PCLITE_WRITE_VECTOR=1`), so both sides keep one protocol.

### D28. Continuous anchor (stage 15, approved P4b)
- `aeadvfs.StartContinuous(db, store, want...)` keeps an anchor for every
  commit. The anchor is the page count and the sum modulo 2^256 of
  HMAC-SHA-256(k, page number || page content) over all pages (k derived
  from key 1 of the file purpose, label `aeadvfs/continuous-anchor`). It
  covers the plaintext, so checkpoints and rekeying do not change it, and a
  commit updates it with the pages it changed only. A sum of keyed PRF
  terms over distinct page numbers cannot be forged without k.
- The VFS follows the WAL: frame headers (page number, commit size) and
  page images of the open transaction are collected by offset (pages
  rewritten in place included); when the commit frame is written, the new
  anchor is computed and `store(prev, next)` runs before the frame reaches
  the disk; an error fails the commit. When the WAL sync returns,
  `store(next, next)` confirms it. Only a crash between those calls leaves
  the previous state acceptable. A commit that fails after its anchor was
  stored stops the chain (`ErrContinuousBroken`) until it is started again.
- Requirements: WAL with synchronous FULL or EXTRA (`ErrNotWAL`), and every
  writer in the same process through the VFS; another process's commits
  are not seen and show up as a mismatch at the next start.
- `pclited`: `PCLITE_DB_CONTINUOUS_ANCHOR` names a file with two lines
  (previous, current), written atomically (temporary file, fsync, rename,
  directory fsync). The instance refuses to open when the database matches
  neither line; a missing file starts a new chain, audited as a security
  event. Cost: two small file writes with fsync per commit.
- The rejected alternatives (hash chain between pages, Merkle tree, SQL
  inside the transaction) stay recorded in PROPOSALS P4b.

### D29. Revocation by access id (stage 16, part of P9)
- `pclite user add` writes a random access id in the user's grants (an
  authenticated file). `pclite user revoke --socket --name` (socket op
  `revoke`, local and same-user only) appends `<id> <user> <time>` to
  `<users>/revoked.list` (fsync), ends the user's sessions, and is audited
  as `auth.revoke` (security).
- The login checks the list after the passphrase, so only the user learns
  `403 revoked`; a wrong passphrase still answers `bad_login`. An unreadable
  list counts as revoked (fail closed).
- No key changes: the user's keyring file stays useless without the
  instance pepper. Rotate and re-encrypt (D26) only when the user may hold
  keys outside the server. Recreating the user issues a new id. Grants made
  before the id existed cannot be revoked by id (`no_access_id`).

### D30. Many databases per instance (stage 17, P9)
- The main database keeps its settings (`PCLITE_DB_*`) and gets a name,
  `PCLITE_DB_NAME` (default `main`). `PCLITE_DATABASES_FILE` lists the
  others as JSON: name, path, file purpose, and optional policy, anchor and
  continuous anchor. Names, paths and purposes must be unique (two files
  under one purpose could have pages swapped); a bad list stops the opening.
- Every database has its own VFS registration, read-write and `query_only`
  pools, anchors and tables. The policy of each database other than the
  main one gets the namespace of its name (`policy.Policy.Namespace`): its
  keys are `column:<db>.<table>.<column>` and `table:<db>.<table>`, and the
  namespace is bound into the associated data, so equal table names never
  share keys and a value copied across databases does not open. A policy
  file with another namespace is refused. The main database keeps plain
  names, so existing data and user keyrings stay valid.
- API: every table route and the console also exist as
  `/v1/db/{db}/tables/...` and `/v1/db/{db}/sql`; the routes without
  `/db/{db}` serve the main database. An unknown name answers
  `404 unknown_database`. `/v1/session` lists the databases where the user
  has a role (`databases`).
- Grants name the tables of the main database alone and the others as
  `<db>.<table>` (`pclite user add --grant sales.orders:write`); the `sql`
  grant opens the console in every database, limited to the tables with
  read there. Audit records and strikes carry `<db>.<table>`.
- Clients: `pclite sql --database NAME`; the web console has a database
  selector.
- Not covered: joins across databases (one query runs in one database;
  `ATTACH` stays in PROPOSALS P8).

### D31. Attached database files (stage 18, approved P8)
- The file layer sees pages, not tables: every table of one file shares the
  file key. A table that needs its own file key therefore lives in its own
  database file, registered with its own purpose (`aeadvfs.Register(name,
  r, "file:sal")`).
- `ATTACH` attaches that **file** to a connection as a second schema; its
  tables become reachable as `sal.<table>` as a consequence, so one query
  can join both files. Nothing is merged: on disk there are still two files,
  each sealed with its own key. What is consolidated is the keyring: one
  keyring may hold both purposes; a keyring without a file's purpose cannot
  open or attach that file.
- `aeadvfs.Attach(conn, schema, path, vfs)` runs `ATTACH` with the file URI
  bound as a parameter and gives a new file the reserved bytes, like Setup
  does for the main file. ATTACH holds per connection, so it belongs in the
  init function of `aeadvfs.Open` (every connection of the pool gets it).
  Schema names follow `[a-z][a-z0-9_]`; `main` and `temp` are refused.
- Each file is a full database of its own: anchors, backup, restore,
  export and rekey run on it by opening it directly with its VFS (also with
  `pclite --db sal.db --purpose file:sal`).
- `policy` names tables without a schema; sealed columns of an attached
  file are read through a `policy.DB` on that file's own connection. In a
  join they come back sealed. `pclited` serves several databases through
  D30, not through ATTACH.

### D32. Load test (stage 19, part of P14)
- `bench/load` (Compose service `loadtest`, files on a named volume so
  commits pay their fsync) runs the same workloads on four variants:
  ncruces without encryption, the stock ncruces Adiantum VFS (one layer),
  aeadvfs (AEAD per page plus Adiantum) and aeadvfs with two sealed columns
  through codec (one with a blind index). WAL, `synchronous=NORMAL`, 8
  concurrent readers; rounds interleave the variants and the median is kept,
  because the shared host varies a lot between runs.
- First run, 2026-12-06 (20,000 rows, 5 s per workload, 3 rounds, 32 CPUs,
  Go 1.27.4; operations per second):

  | Variant | point select | range select (50 rows) | insert, 1 per tx | insert, 100 per tx (rows) | mixed reads | mixed writes |
  |---|---|---|---|---|---|---|
  | SQLite (ncruces, no encryption) | 109,706 | 47,037 | 15,541 | 109,133 | 89,610 | 6,141 |
  | ncruces Adiantum VFS (1 layer) | 89,707 | 41,862 | 12,576 | 85,939 | 74,798 | 3,425 |
  | aeadvfs (AEAD + Adiantum) | 83,784 | 39,487 | 11,807 | 58,348 | 66,488 | 2,792 |
  | aeadvfs + sealed columns | 62,752 | 20,652 | 9,642 | 41,396 | 43,486 | 2,572 |

- Reading: the file layer keeps about 76% of plain reads (point) and 84%
  (range); the AEAD pass costs about 7% over Adiantum alone. Batched writes
  pay the most for the file layer (53% of plain), single-row commits less
  (76%), since the fsync dominates them. The largest cost is the value
  layer: opening two sealed values per row takes a further quarter of point
  reads and half of range reads. Next levers (P14): the value layer first,
  then the tuned WASM build and the writer pattern.

### D33. Named queries (stage 20, approved P17)
- Storage: the table `pcl_queries` inside each database (name, SQL,
  parameters as JSON, description, who created and changed it, when). It is
  sealed, anchored and backed up with the data, and every database has its
  own. Policy table names cannot start with `pcl_` (reserved). The console
  cannot read it (not a policy table).
- Grants: `query_admin` (`--grant queries`) creates, changes, deletes and
  runs every query; `queries` lists the names a user may run (`<name>`,
  `<db>.<name>`), independent of the `sql` console grant. Refusals are
  strikes, as for tables.
- Creation (`POST /v1/[db/{db}/]queries`, `PUT .../queries/{name}`): the
  server prepares the SQL under the console authorizer with every policy
  table of that database allowed: one statement, read-only, listed
  functions only, parameters written `:name` (positional `?` refused). The
  parameters come from the statement itself; `index` maps a parameter to an
  indexed encrypted column, checked against the policy.
- Running (`POST .../queries/{name}/run`, `{params, limit}`): the values must
  match the parameters exactly; they are bound, never concatenated. An index
  parameter is replaced by its blind index, computed with the caller's key
  (`policy.DB.BlindIndex`; no key answers `no_key`). The query may read every
  policy table of its database (the administrator decides what it returns:
  definer's choice of rows and columns), but sealed values still open only
  with the caller's keys, so a query never grants a key.
- Audit: `query.create|update|delete` with the SQL (clipped), `query.run`
  with the query name only, never the values.
- Web console: lists the queries the user may run with a field per
  parameter; for administrators, saves the editor's SQL as a named query and
  deletes. `pclite` has no query command yet (curl or the console).

## Threat model

See [THREAT-MODEL.md](THREAT-MODEL.md): assets, adversaries, guarantees,
what is not covered and the operational rules.
