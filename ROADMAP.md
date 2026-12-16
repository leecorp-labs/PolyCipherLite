# Roadmap

What is decided and built, by stage. The reasons and limits of each stage
are in its decision (linked). Ideas not yet decided are in
[PROPOSALS.md](PROPOSALS.md).

No version is released yet. The first release, `v0.1.0`, comes after the
current stages are validated in use; until then the API may change.

| Stage | Scope | Status |
|---|---|---|
| 0 | Skeleton: license, docs, Dockerfile, Compose, lint and vulnerability tools | done |
| 1 | File spike: `ncruces` with `adiantum` and `xts` | done ([D01](docs/decisions/D01-sqlite-driver-ncruces-go-sqlite3.md)) |
| 2 | Keyring | done ([D06](docs/decisions/D06-keyring-envelope-encryption-with-versioned-data-ke.md)) |
| 3 | Own VFS with per-page AEAD | done ([D07](docs/decisions/D07-file-layer-aeadvfs.md)) |
| 3.1 | Integrity anchor against rollback | done ([D08](docs/decisions/D08-integrity-anchor.md)) |
| 3.2 | Backup and restore with automatic re-anchor | done ([D09](docs/decisions/D09-backup-and-restore.md)) |
| 4 | Column and cell encryption | done ([D10](docs/decisions/D10-column-and-cell-encryption-codec.md)) |
| 5 | Table encryption: one key for all columns of a table | done ([D11](docs/decisions/D11-table-encryption-codec-table.md)) |
| 6 | `database/sql` wrapper with per-table policy; per-user keyrings | done ([D12](docs/decisions/D12-sql-wrapper-with-a-declared-policy-policy.md)) |
| 7a | Export/import between formats (re-key, plain SQLite) | done ([D13](docs/decisions/D13-export-and-import.md)) |
| 7b | Command-line tool `pclite` and final image | done ([D14](docs/decisions/D14-command-line-tool-pclite.md)) |
| 8 | Hardening | done ([THREAT-MODEL](THREAT-MODEL.md)) |
| 9a | API server skeleton: `server/` module, TLS 1.3 (optional mTLS), health, audit, locales, image | done ([D15](docs/decisions/D15-api-server-skeleton-pclited.md)) |
| 9b | Instance opening: server keyring from configuration; `keyring.WithPepper` | done ([D16](docs/decisions/D16-instance-opening.md)) |
| 9c | Users and login: passphrase + pepper open the user keyring, expiring sessions, attempt limits before Argon2id | done ([D17](docs/decisions/D17-users-and-login.md)) |
| 9d | API resources over `policy` (get, find, insert, update, delete per table), never generic SQL | done ([D18](docs/decisions/D18-table-resources.md)) |
| 9e | Read-only SQL console (`POST /v1/sql`, `pclite sql`): grants enforced, decryption after SQL | done ([D19](docs/decisions/D19-read-only-sql-console.md)) |
| 10a | Sealed start: opt-in gate, local unseal/seal over a Unix socket | done ([D20](docs/decisions/D20-sealed-start-and-local-unseal.md)) |
| 10b | Remote unseal with a one-time X25519 exchange (`/v1/unseal`, `pclite unseal --server`) | done ([D21](docs/decisions/D21-remote-unseal.md)) |
| 10c | Permanent seal: once enabled only the typed sealed passphrase opens; enabling while open closes the instance | done ([D22](docs/decisions/D22-permanent-seal.md)) |
| 10d | User login with the same one-time exchange; plaintext login on by default, `PCLITE_LOGIN_PLAINTEXT=off` for exchange only | done ([D23](docs/decisions/D23-login-exchange.md)) |
| 11 | Access strikes: improper accesses audited as security events; a limit blocks the user until an administrator unblocks | done ([D24](docs/decisions/D24-access-strikes.md)) |
| 12 | Backup modes by seal: seal-key backup when the seal is enabled, database key otherwise, plaintext only by explicit opt-in and never with the seal | done ([D25](docs/decisions/D25-backup-modes-by-seal.md)) |
| 13 | Key retirement: `keyring.Retire`, page and value key usage, rekey and re-encryption, `pclite rekey` and `pclite keyring retire` | done ([D26](docs/decisions/D26-key-retirement.md)) |
| 14 | Web SQL console: `/console/` served by `pclited`, own HTML/CSS/JS, strict CSP, exchange login in the browser | done ([D27](docs/decisions/D27-web-sql-console.md)) |
| 15 | Continuous rollback detection: anchor of every commit, stored before the commit reaches the disk (`aeadvfs.StartContinuous`, `PCLITE_DB_CONTINUOUS_ANCHOR`) | done ([D28](docs/decisions/D28-continuous-anchor.md)) |
| 16 | Revocation by access id: `pclite user revoke`, login refused without rotating keys | done ([D29](docs/decisions/D29-revocation-by-access-id.md)) |
| 17 | Many databases per instance: `/v1/db/{db}/...`, file purpose, policy namespace and anchors per database, grants `<db>.<table>` | done ([D30](docs/decisions/D30-many-databases-per-instance.md)) |
| 18 | Attached database files: `aeadvfs.Attach`, joins across files with one key per file, anchors and backups per file | done ([D31](docs/decisions/D31-attached-database-files.md)) |
| 19 | Load test: plain SQLite, stock Adiantum VFS, aeadvfs, aeadvfs with sealed columns (`docker compose run --rm --build loadtest`) | done ([D32](docs/decisions/D32-load-test.md)) |
| 20 | Named queries: stored in each database, created through the API by query administrators, run by name with values only, web console support | done ([D33](docs/decisions/D33-named-queries.md)) |
| 21 | Passphrase length rule: 24 characters for the server's secrets, 16 for users, at most 512 | done ([D34](docs/decisions/D34-passphrase-length.md)) |
| 22 | Administration through the API and the web console: create tables (keys included), create users, change their grants, unblock, revoke; list of API routes | done ([D35](docs/decisions/D35-tables-created-at-run-time.md), [D36](docs/decisions/D36-user-administration-through-the-api.md)) |
| 23 | Keys the server manages: no key shown or named, tables created without passphrase (keys in the database), access changed without the user's passphrase (envelopes), grant `tables` | done ([D37](docs/decisions/D37-keys-the-server-manages.md)) |
| 24 | Key rotation of run-time tables (by an administrator, on revocation, by age) and re-encryption in verified batches, manual or on schedule inside pclited; large test (`rekeytest`) | done ([D38](docs/decisions/D38-key-rotation-of-run-time-tables.md)) |
| 25 | Key dates in the keyring (`Key.Created`, `OlderThan`) and the file key in use (`aeadvfs.RekeyPages`, temporary copy on disk); file key study | done ([D39](docs/decisions/D39-key-dates-and-the-file-key.md)) |
| 26 | Unseal page in the web console; web setup of a new instance (`PCLITE_WEB_SETUP`): unseal passphrase and first administrator, once | done ([D40](docs/decisions/D40-web-setup-of-a-new-instance.md)) |
| 27 | Writes: background WAL checkpoints with soft and hard limits, a queue of writers per database, set at run time from the web console (`/v1/settings`) | done ([D41](docs/decisions/D41-background-checkpoints-and-write-queue.md)) |
| 28 | Web management: settings at run time (rotation, re-encryption, sessions, strikes, plain login) and the emergency seal; databases created from the console; links between tables (by id or blind); tables pane redesigned; `pclited extract` for recovery and analysis; API keys created by each user | done ([D42](docs/decisions/D42-settings-at-run-time-and-emergency-seal.md), [D43](docs/decisions/D43-databases-created-at-run-time.md), [D44](docs/decisions/D44-links-between-tables.md), [D46](docs/decisions/D46-extraction-for-recovery.md), [D47](docs/decisions/D47-api-keys.md)) |
| 29 | Users by database: the Users tab lists each database and its tables to grant (roles and encrypted columns); roles (groups) that bundle databases, tables and keys, with users linked to them; removing a database created at run time | done ([D45](docs/decisions/D45-roles.md), [D48](docs/decisions/D48-removing-a-database.md)) |
| 30 | Web console templates: tables and queries to start from | planned |
| 31 | Monitoring, near the end: Prometheus metrics (requests and latency per route, re-encryption progress, refused logins, Go runtime) and Go profiles (pprof), both off by default, on an internal port apart from the API; counts and times only, never data, keys or user names | done ([D49](docs/decisions/D49-metrics-and-profiles.md)) |

## Next

- `v0.1.0` released with stages 0 to 28 ([CHANGELOG](CHANGELOG.md)).
- `v0.2.0` released: stage 29 (groups, users by database, removing a database) and stage 31 (metrics and profiles).
- `v0.2.1` released: the fix of the soft WAL limit and writes before re-encryption batches.
- `v0.3.0` (planned): the Monitoring tab of the web console (cost and use) and the studies in [docs/studies/](docs/studies/).
- Open proposals: [PROPOSALS.md](PROPOSALS.md) (the rest of the
  performance work, cipher profiles, an own SQLite build, offline
  decryption, and others).
