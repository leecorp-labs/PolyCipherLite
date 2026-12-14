# Architecture

How PolyCipherLite is built today: its parts, the keys, the main flows and
the boundaries. The reasons behind each choice are in
[docs/decisions/](docs/decisions/), one file per decision (index at the
end). How to use it: [docs/USAGE.md](docs/USAGE.md) (server and tool) and
[docs/SDK.md](docs/SDK.md) (Go library).

## Overview

SQLite itself never encrypts anything and never sees a key. All
cryptography runs in Go, at two points of the flow:

```
application value
   │  [value layer: codec / policy]   seals columns and cells before SQL
   ▼
SQL → SQLite engine (WASM through wazero; plaintext pages only in its memory)
   │  page write / read
   ▼
[file layer: aeadvfs, a VFS]          seals every page of .db, -wal, -journal
   ▼
disk
```

The file layer protects the database at rest and its integrity. The value
layer also protects data from whoever holds an open connection without the
right key. Both take their keys from one keyring.

## Components

| Part | Packages | Responsibility |
|---|---|---|
| Keyring | `keyring` | Random data keys per purpose, rotation and retirement, sealing under a passphrase (Argon2id, optional pepper) or a `Wrapper` ([D06](docs/decisions/D06-keyring-envelope-encryption-with-versioned-data-ke.md)) |
| File layer | `aeadvfs` | VFS sealing each page (XChaCha20-Poly1305 in reserved bytes, over Adiantum); anchors, continuous anchor, backup, restore, export, import, attach, rekey ([D07](docs/decisions/D07-file-layer-aeadvfs.md)) |
| Value layer | `codec` | Sealed values bound to table, column and row; blind indexes ([D10](docs/decisions/D10-column-and-cell-encryption-codec.md)) |
| Declared tables | `policy` | `database/sql` wrapper: which columns are sealed, access by keyring, key usage and re-encryption ([D12](docs/decisions/D12-sql-wrapper-with-a-declared-policy-policy.md)) |
| Shared internals | `internal/aeadcache`, `internal/harden`, `internal/serverkeys`, `internal/unsealx` | AEAD per key id; no core dumps; pepper, user and grants files; the one-time X25519 exchange |
| Command-line tool | `cmd/pclite`, `internal/cli`, `locales` | `pclite`: keyrings, users, anchors, backups, exports, rekey, seal, SQL client ([D14](docs/decisions/D14-command-line-tool-pclite.md)) |
| API server | `server/` (own Go module) | `pclited`: TLS 1.3, login, grants, tables, SQL console, named queries, seal, web console ([D15](docs/decisions/D15-api-server-skeleton-pclited.md)) |
| Tools | `bench/load`, `bench/sqlcipher`, `internal/filespike`, `scripts/` | Load test, benchmarks, the first spike, fuzzing and the trial instance |

Inside `server/internal`:

| Package | Responsibility |
|---|---|
| `config`, `tlsconf` | Settings from the environment; TLS 1.3 and optional mTLS |
| `instance` | Opens the server keyring and every database (pools, anchors, tables, named query store) |
| `gate`, `state` | Sealed or open state; the local Unix socket (unseal, seal, enable, unblock, revoke) |
| `auth` | Login, sessions, attempt limits, strikes, blocks, revocation |
| `api`, `web` | HTTP routes, errors in the client's language, the web console files |
| `admin` | User administration through the API (list, create, grants) |
| `queries` | Named query store |
| `audit` | JSON lines audit log |

## Keys and purposes

Every key is named by a purpose inside a keyring. A user keyring holds only
the purposes shared with that user (`keyring.Share`).

| Purpose | Used for |
|---|---|
| `file:<db>` | The file layer of one database file (key 1 also derives the anchor keys) |
| `column:<table>.<column>` | One sealed column (key 1 also derives its blind index key) |
| `table:<table>` | Every sealed column of a table with `TableKey` |
| `column:<db>.<table>.<column>`, `table:<db>.<table>` | The same, in a database other than the main one ([D30](docs/decisions/D30-many-databases-per-instance.md)) |
| `server:pepper` | Derives the pepper of user keyrings and the key of grants files |
| `server:sealed` | Marks a server keyring whose seal is enabled; its key encrypts seal-mode backups |

## Main flows

**Writing a row** through `policy` or the API: the row key and each value of
a sealed column go to `codec`, which seals the value bound to table, column,
row and key id, and computes its blind index; SQLite stores ciphertext;
`aeadvfs` seals the page before it reaches the disk.

**Reading a row:** `aeadvfs` authenticates each page it reads (a changed,
moved or foreign page fails with an I/O error); `policy` opens the sealed
values the keyring has keys for; without the key, `ErrNoAccess`.

**Login** (`pclited`): the client gets a one-time X25519 key and sends its
passphrase sealed for it and bound to the user; limits per address and per
user run before Argon2id; the passphrase plus the instance pepper opens the
user keyring, which lives only in the session's memory
([D17](docs/decisions/D17-users-and-login.md), [D23](docs/decisions/D23-login-exchange.md)).

**Opening the instance:** from the passphrase file, or, with the seal, only
with the passphrase typed at the local socket or sent through the same
exchange; a restart or `seal` closes it again and wipes the keys
([D20](docs/decisions/D20-sealed-start-and-local-unseal.md), [D22](docs/decisions/D22-permanent-seal.md)).

**Rollback detection:** an anchor (HMAC over every page tag) is computed on
demand and checked on open; the continuous anchor stores the anchor of
every commit before it reaches the disk
([D08](docs/decisions/D08-integrity-anchor.md), [D28](docs/decisions/D28-continuous-anchor.md)).

**Backup and restore:** a backup is sealed like the database (or with the
seal key when the seal is enabled) and comes with its anchor; a restore
checks it first and re-anchors in the same call
([D09](docs/decisions/D09-backup-and-restore.md), [D25](docs/decisions/D25-backup-modes-by-seal.md)).

## Files of a server instance

All in the `/data` volume of `pclited`:

| File | What it is |
|---|---|
| `server.keyring`, `server.pass` | Server keyring and its passphrase (no passphrase file once the seal is enabled; then `server.keyring.sealed` marks it) |
| `app.db` (and others) | Databases, sealed by `aeadvfs`; named queries in `pcl_queries`, tables created at run time in `pcl_tables`; the main database also keeps administrator settings in `pcl_settings` the roles in `pcl_roles` and the databases created at run time in `pcl_databases` (their file keys in its `pcl_keys`) |
| `users/<name>.keyring`, `users/<name>.grants` | User keyrings (need the instance pepper) and authenticated grants |
| `users/<name>.blocked`, `users/revoked.list` | Blocks after strikes, revoked access ids |
| `*.anchor`, `*.canchor` | Anchors and continuous anchors |
| `audit.log`, `unseal.sock` | Audit log (JSON lines) and the local administration socket |
| `tls/` | Server certificate and key |

## Boundaries

- The library reads no environment and logs nothing; it returns sentinel
  errors and reports actions through observer callbacks
  ([D05](docs/decisions/D05-library-errors-are-part-of-the-api.md)).
- `pclited` trusts the host it runs on: whoever controls the process memory
  or holds the server keyring passphrase controls the data
  ([THREAT-MODEL.md](THREAT-MODEL.md)).
- Generic SQL never writes: writes go through the table routes and
  `policy`; the console and named queries are read-only and decrypt after
  SQL, outside the engine.
- No CGO and no runtime dependency outside the Go binary; the web console
  is plain HTML, CSS and JavaScript embedded in it.

## Decisions

Each decision records what was chosen, why, and its limits. Numbers are
stable and are cited in code comments as `ARCHITECTURE Dnn`.

| Decision | Title | Stage |
|---|---|---|
| [D1](docs/decisions/D01-sqlite-driver-ncruces-go-sqlite3.md) | SQLite driver: `ncruces/go-sqlite3` | — |
| [D2](docs/decisions/D02-no-fork-of-the-driver.md) | No fork of the driver | — |
| [D3](docs/decisions/D03-value-layer-on-golang-org-x-crypto.md) | Value layer on `golang.org/x/crypto` | — |
| [D4](docs/decisions/D04-value-layer-is-driver-independent.md) | Value layer is driver-independent | — |
| [D5](docs/decisions/D05-library-errors-are-part-of-the-api.md) | Library errors are part of the API | — |
| [D6](docs/decisions/D06-keyring-envelope-encryption-with-versioned-data-ke.md) | Keyring: envelope encryption with versioned data keys | 2 |
| [D7](docs/decisions/D07-file-layer-aeadvfs.md) | File layer: `aeadvfs` | 3 |
| [D8](docs/decisions/D08-integrity-anchor.md) | Integrity anchor | 3.1 |
| [D9](docs/decisions/D09-backup-and-restore.md) | Backup and restore | 3.2 |
| [D10](docs/decisions/D10-column-and-cell-encryption-codec.md) | Column and cell encryption: `codec` | 4 |
| [D11](docs/decisions/D11-table-encryption-codec-table.md) | Table encryption: `codec.Table` | 5 |
| [D12](docs/decisions/D12-sql-wrapper-with-a-declared-policy-policy.md) | SQL wrapper with a declared policy: `policy` | 6 |
| [D13](docs/decisions/D13-export-and-import.md) | Export and import | 7a |
| [D14](docs/decisions/D14-command-line-tool-pclite.md) | Command-line tool `pclite` | 7b |
| [D15](docs/decisions/D15-api-server-skeleton-pclited.md) | API server skeleton `pclited` | 9a |
| [D16](docs/decisions/D16-instance-opening.md) | Instance opening | 9b |
| [D17](docs/decisions/D17-users-and-login.md) | Users and login | 9c |
| [D18](docs/decisions/D18-table-resources.md) | Table resources | 9d |
| [D19](docs/decisions/D19-read-only-sql-console.md) | Read-only SQL console | 9e |
| [D20](docs/decisions/D20-sealed-start-and-local-unseal.md) | Sealed start and local unseal | 10a |
| [D21](docs/decisions/D21-remote-unseal.md) | Remote unseal | 10b |
| [D22](docs/decisions/D22-permanent-seal.md) | Permanent seal | 10c |
| [D23](docs/decisions/D23-login-exchange.md) | Login exchange | 10d |
| [D24](docs/decisions/D24-access-strikes.md) | Access strikes | 11 |
| [D25](docs/decisions/D25-backup-modes-by-seal.md) | Backup modes by seal | 12 |
| [D26](docs/decisions/D26-key-retirement.md) | Key retirement | 13 |
| [D27](docs/decisions/D27-web-sql-console.md) | Web SQL console | 14 |
| [D28](docs/decisions/D28-continuous-anchor.md) | Continuous anchor | 15 |
| [D29](docs/decisions/D29-revocation-by-access-id.md) | Revocation by access id | 16 |
| [D30](docs/decisions/D30-many-databases-per-instance.md) | Many databases per instance | 17 |
| [D31](docs/decisions/D31-attached-database-files.md) | Attached database files | 18 |
| [D32](docs/decisions/D32-load-test.md) | Load test | 19 |
| [D33](docs/decisions/D33-named-queries.md) | Named queries | 20 |
| [D34](docs/decisions/D34-passphrase-length.md) | Passphrase length | 21 |
| [D35](docs/decisions/D35-tables-created-at-run-time.md) | Tables created at run time | 22 |
| [D36](docs/decisions/D36-user-administration-through-the-api.md) | User administration through the API | 22 |
| [D37](docs/decisions/D37-keys-the-server-manages.md) | Keys the server manages | 23 |
| [D38](docs/decisions/D38-key-rotation-of-run-time-tables.md) | Key rotation and re-encryption | 24 |
| [D39](docs/decisions/D39-key-dates-and-the-file-key.md) | Key dates and the file key | 25 |
| [D40](docs/decisions/D40-web-setup-of-a-new-instance.md) | Web setup of a new instance | 26 |
| [D41](docs/decisions/D41-background-checkpoints-and-write-queue.md) | Background checkpoints and a queue of writers | 27 |
| [D42](docs/decisions/D42-settings-at-run-time-and-emergency-seal.md) | Settings at run time and the emergency seal | 28 |
| [D43](docs/decisions/D43-databases-created-at-run-time.md) | Databases created at run time | 28 |
| [D44](docs/decisions/D44-links-between-tables.md) | Links between tables | 28 |
| [D45](docs/decisions/D45-roles.md) | Roles (groups of grants) | 29 |
| [D46](docs/decisions/D46-extraction-for-recovery.md) | Extraction for recovery and analysis | 28 |
| [D47](docs/decisions/D47-api-keys.md) | API keys | 28 |
| [D48](docs/decisions/D48-removing-a-database.md) | Removing a database created at run time | 29 |
| [D49](docs/decisions/D49-metrics-and-profiles.md) | Metrics and profiles | 31 |

## Threat model

See [THREAT-MODEL.md](THREAT-MODEL.md): assets, adversaries, guarantees,
who recovers what, what is not covered and the operational rules.
