# Changelog

All notable changes are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Project skeleton: MPL-2.0 license, documentation, Dockerfile, Compose
  services for build, test, lint and vulnerability checks.
- Stage 1 file spike (`internal/filespike`): leak, wrong-key, backup,
  rollback and tamper tests for the `adiantum` and `xts` VFSs of
  `ncruces/go-sqlite3` v0.38.1, and benchmarks against SQLCipher
  (`bench/sqlcipher`, benchmark-only module).
- Compose services `bench` and `tidy`.
- `keyring` package: versioned data keys per purpose, rotation, HKDF
  subkeys, sealing under a passphrase (Argon2id) or a pluggable `Wrapper`,
  tamper detection and audit events. Opening rejects duplicate key material.
- Compose service `fmt` (`gofmt -w` as the host user).
- `aeadvfs` package: SQLite VFS sealing every page of the database, WAL and
  rollback journal with XChaCha20-Poly1305 in reserved page bytes, over the
  Adiantum VFS; `Setup`/`Open` helpers; key rotation page by page.
- `keyring.ActiveID`.
- `aeadvfs.ComputeAnchor` / `VerifyAnchor`: integrity anchor (HMAC-SHA-512
  over page tags) that detects whole-file and single-page rollback.
- `aeadvfs.Backup` / `Restore`: encrypted backup with its anchor; restore
  checks the backup, restores and re-anchors in one audited call.
- `codec` package: column and cell encryption bound to table, column and
  row key; blind index; `Reencrypt` after rotation; fuzz test.
- `internal/aeadcache`: AEAD cache per key id shared by `aeadvfs` and `codec`.
- `codec.Table`: one key for all columns of a table, per-column associated
  data and blind index.
- `policy` package: declared per-table policy over `database/sql` (Insert,
  Get, FindBy, Update, Delete, CreateTables), typed values, access bound to
  the keyring (`ErrNoAccess`, audited).
- `keyring.Share` (per-user keyrings, audited) and `_` allowed in purposes.
- `policy`: `AutoIncrement` tables; `Insert` returns the row key.
- `aeadvfs.Export` / `Import`: re-key to another registration, plaintext
  export only with `AllowPlaintext`, import of plain SQLite files; audit
  events mark insecure operations.
- `pclite` command-line tool (keyring, anchor, verify, backup, restore,
  export, import), texts in `locales/` (en, pt-BR), JSON audit log.
- Final image: `scratch` with the `pclite` binary and UBI 10 release files,
  non-root, no shell; Compose service `pclite` with the `pclite-data` volume.
- `.golangci.yml` link to `golangci.yml`, so tools find the lint
  configuration (hidden files stay out of the build context).
- Hardening: fuzz targets for keyrings, anchors and database files, `fuzz`
  Compose service (`FUZZTIME`); `pclite` disables core dumps and is
  non-dumpable; constant-time comparison of secret values; THREAT-MODEL.md.
- `server/` module and `pclited` API server skeleton: TLS 1.3 with optional
  mTLS, `/healthz` and `/readyz`, localized JSON responses, protective
  headers, audit log, `scratch` image and Compose service.
- `locales.LoadFS` for other programs' catalogs.
- `keyring.WithPepper` and `ErrPepperRequired` (with downgrade refusal).
- `pclited` opens the instance before serving: server keyring, pepper,
  database, optional anchor check; `/readyz` reflects it.
- `pclite passfile`: writes a passphrase file with mode 0600.
- `pclited` users and login: `POST /v1/login`, `POST /v1/logout`,
  `GET /v1/session`; user keyrings sealed with the pepper; limits per
  address and user before Argon2id; decoy for unknown users; expiring
  sessions with keys wiped. `pclite user add`.
- `pclited` table resources: get, find (paged), insert, update and delete
  per table, from `PCLITE_POLICY_FILE`; per-user grants (`read`, `write`,
  `delete`) authenticated by the server keyring, plus the user keyring for
  decryption; errors as `{"error":{"code","message"}}`; every access
  audited. `pclite user add --grant`; `policy.ErrValueType`.
- Read-only SQL console: `POST /v1/sql` (query_only pool, SQLite authorizer,
  table grants, decryption after SQL with the user's keys, query audited) and
  `pclite sql`; `sql` grant; `policy.DB.Open`.
- Sealed start (`PCLITE_SEAL=on`): `pclited` waits sealed, opens through a
  local Unix socket (mode 0600, same user, progressive delay, audited);
  `seal` ends sessions and wipes keys. `pclite unseal|seal --socket`.
- Remote unseal: `POST /v1/unseal/start` and `POST /v1/unseal` with a one-time
  X25519 + HKDF + AES-GCM exchange (`internal/unsealx`); `pclite unseal --server`.
- Permanent seal: `pclite seal --enable` (or the first typed opening with
  `PCLITE_SEAL=on`) re-seals the server keyring, marks it `server:sealed` and
  writes `<keyring>.sealed`; a sealed keyring never opens from a file. The
  passphrase file is optional (without it the server starts sealed).
- Login exchange: `POST /v1/login/start` + `POST /v1/login` with the
  passphrase sealed for a one-time X25519 key and bound to the user
  (`unsealx.SealFor/OpenFor`, `unsealx.Pool`); `pclite sql` uses it.
  The plain passphrase stays accepted by default;
  `PCLITE_LOGIN_PLAINTEXT=off` leaves only the exchange.
- Access strikes: improper accesses (role, key, console table beyond the
  grants) are audited as `access.strike`; `PCLITE_STRIKE_LIMIT` in
  `PCLITE_STRIKE_WINDOW` ends the user's sessions and blocks logins
  (`403 blocked`, marker `<user>.blocked`) until
  `pclite user unblock --socket --name` (socket op `unblock`).
- Backup modes by seal: with `server:sealed` in the keyring, `pclite backup`
  encrypts with the seal key (marker `<backup>.sealed`) and `pclite restore`
  follows the marker; plaintext export is refused while the seal is enabled.
- Key retirement: `keyring.Retire`, `aeadvfs.KeyUsage`/`Rekey`,
  `policy.DB.KeyUsage`/`Reencrypt`/`CheckRetire`, `policy.ParseJSON`;
  `pclite rekey [--policy]` and `pclite keyring retire --id`.
- Web SQL console at `/console/` (`PCLITE_WEB_CONSOLE`, default on): own
  HTML/CSS/JS, strict CSP, login through the exchange with WebCrypto; Compose
  service `webtest` checks the browser code against a Go vector.
- Continuous anchor: `aeadvfs.StartContinuous` stores the anchor of every
  commit before it reaches the disk (WAL, synchronous=FULL);
  `PCLITE_DB_CONTINUOUS_ANCHOR` makes `pclited` refuse a rolled-back
  database. `pclited` now fsyncs the directory after atomic file writes.
- Revocation by access id: grants carry an access id; `pclite user revoke`
  (socket op `revoke`) ends the sessions and refuses the login (`403
  revoked`) without rotating keys.
- Many databases per instance: `PCLITE_DB_NAME`, `PCLITE_DATABASES_FILE`,
  routes `/v1/db/{db}/...`, `policy.Policy.Namespace` (keys and associated
  data per database), grants `<db>.<table>`, `pclite sql --database`, and a
  database selector in the web console.
- `pclite restore --replace`: over a damaged database (restore in place
  fails), checks the backup first, keeps the damaged files as
  `<db>.damaged-<time>` and restores into a new file.
- Trial instance: Compose services `demo-setup` (test certificates, keyring,
  example policy, two users) and `demo-check` (end-to-end check), README "Try
  it"; `PCLITE_HOST_PORT`.
- Web console: the administrator's form no longer shows for other users
  (the server already refused them), disabled buttons look disabled, wider
  fields.
- Named queries: stored in `pcl_queries` of each database; routes
  `/v1/[db/{db}/]queries` (list, create, show, change, delete, run); grants
  `queries` and `query:<name>`; `:name` parameters bound by name, blind-index
  parameters; web console support; `policy.DB.BlindIndex`.
- Policy table names can no longer start with `pcl_` (reserved for the
  server's own tables).
- Load test (`bench/load`, Compose service `loadtest`): plain SQLite, the
  stock Adiantum VFS, aeadvfs and aeadvfs with sealed columns; first results
  in ARCHITECTURE D32.
- Attached database files: `aeadvfs.Attach` attaches another file (its own
  purpose and key) as a schema, for joins across files; anchors and backups
  stay per file.
- End-to-end scenarios (`server/internal/scenario`): what the administrator,
  `pclite` and a limited user can recover, and damage handling.
