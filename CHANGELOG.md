# Changelog

All notable changes are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Monitoring tab in the web console (administrators, `GET /v1/status`):
  CPU, memory, disk, open files, sessions, requests and errors, sign-ins
  and refusals, the most used routes with their times, and each database's
  size and WAL, refreshed every 5 seconds. The Prometheus text also shows
  the process CPU time, resident memory and open files.
- Studies to reuse, with their commands and numbers
  ([docs/studies/](docs/studies/)): SQLite writes and the WAL, and
  PolyCipherLite under load, crashes and damage.

### Changed

- With the soft WAL limit (64 MB by default), writes now pause for the
  restart instead of failing: seconds on a busy disk, a few times under
  full load. Turning it off (`PCLITE_WAL_SOFT_LIMIT=0`) avoids the pauses,
  but a large WAL made writes fail under re-encryption on a slow machine
  in our tests ([docs/studies/sqlite-wal-writes.md](docs/studies/sqlite-wal-writes.md)).
- The GitHub workflow runs only on version tags; `main` is checked locally
  before each tag.

## [0.2.1] - 2026-12-16

### Fixed

- The soft WAL limit could make a writer fail with "database is locked":
  the WAL was truncated outside the writers' turn, and a truncation holds
  SQLite's write lock while it syncs the file, seconds on a busy disk.
  Past the soft limit (64 MB) the WAL now starts over (RESTART) in the
  writers' turn of the queue, counting the WAL in use, not the file:
  writes wait instead of failing, for seconds under full load on a busy
  disk.
- Users' writes could queue behind re-encryption batches. Writes now go
  first in the queue of each database (`policy.WriteQueue.DoLow`,
  `policy.WithLowPriority`); a batch waits while writes wait, up to 1 s,
  so re-encryption still moves on.

## [0.2.0] - 2026-12-14

Stages 29 and 31 of the [ROADMAP](ROADMAP.md): groups of grants, users by
database, removing a database, metrics and profiles. The library API is
unchanged; databases and files of 0.1.x open as they are. Going back to
0.1.x after linking users to groups: those users cannot sign in there
(their grants file names their groups, which 0.1.x refuses); unlink them
first.

### Added

- Roles (groups of grants): an administrator defines tables of any
  database, encrypted columns, SQL and named queries once and links users
  to them; members and their API keys get them at once, and columns they
  lose get new keys (`/v1/roles`, Users tab).
- The Users tab shows the grants of every database, grouped by database,
  for users and groups.
- Removing a database created at run time (`DELETE /v1/databases/{name}`
  with its name typed again, or the database bar): its files are set aside
  under `removed/`, never deleted.
- The console marks the main database as the manager of the instance.
- Metrics for Prometheus and Go profiles (`PCLITE_METRICS_ADDR`,
  `PCLITE_PPROF`), off by default, on a TLS listener apart from the API:
  requests and latency by route pattern, audited events (logins, refusals,
  strikes, blocks), re-encryption, the seal, sessions, the WAL of each
  database and the Go runtime; never values, keys, table or user names.

## [0.1.1] - 2026-12-14

### Fixed

- A read during a key rotation could fail as an integrity error: a session
  that had already received the new key wrote with it while another one
  still lacked it, or a re-encryption batch wrote with it before delivery.
  The keys now reach every session in one pass, and rotations wait for the
  batch in progress.
- The soft WAL limit could make a writer fail with "database is locked":
  its truncate copied leftover frames holding the write lock. It now runs
  only when the passive checkpoint left nothing to copy.

### Changed

- The administration part of the usage guide moved to its own file,
  [docs/ADMIN.md](docs/ADMIN.md).

## [0.1.0] - 2026-12-14

First version: stages 0 to 28 of the [ROADMAP](ROADMAP.md); each links to
its decision in [docs/decisions/](docs/decisions/). The Go library is the
module `github.com/leecorp-labs/PolyCipherLite` (`go get
github.com/leecorp-labs/PolyCipherLite@v0.1.0`); the server `pclited` and
the tool `pclite` ship as binaries and images. Not reviewed by third
parties yet.

### Fixed

- `aeadvfs`: an empty or unknown VFS name in `Open`, `Attach`, `Backup`,
  `Restore` and `Export` is refused (`ErrVFS`); it used to read or write
  the file without encryption.
- `pclite restore --replace`: a recovery run again within the same second
  overwrote the damaged files set aside by the first one.
- `aeadvfs.Rekey` ran out of memory on databases over about 200 MB with
  `temp_store=memory` (pclited's setting): the copy now goes to a
  temporary file, encrypted, next to the database.
- An interrupted restore made `pclite verify` and pclited report a rollback;
  they still refuse the database, and now say that a restore was
  interrupted and must run again.

### Added

**Library (pure Go, no CGO)**
- `keyring`: random data keys per purpose with their creation dates
  (`OlderThan` lists those to rotate), rotation, retirement, sharing per
  user, import and merge into an open keyring, sealing under an Argon2id
  passphrase (optional pepper) or a `Wrapper`, audit observer.
- `aeadvfs`: VFS sealing every page of the database, WAL and journal
  (XChaCha20-Poly1305 over Adiantum); integrity anchors, continuous
  rollback detection, backup and restore with re-anchor, export and import
  (re-key, plain SQLite), attached files with their own key, key usage and
  rekey (also while the database is in use, `RekeyPages`); FTS5 full-text
  search tested on encrypted files.
- `codec`: sealed columns and cells bound to table, column and row, whole
  tables under one key, blind indexes for equality search.
- `policy`: `database/sql` wrapper with declared tables, access by keyring,
  auto-increment keys, namespaces per database, key usage, re-encryption,
  blind indexes for hand-written queries, links between tables
  (`References`: a SQL foreign key, or a blind link sealed with its
  value), `Scan` to read every row with what the keyring opens; a queue that serves the writes
  of a database in turn (`WriteQueue`).
- `aeadvfs.StartCheckpointer`: WAL checkpoints in the background with a
  soft and a hard size limit, changed while running.

**Command-line tool `pclite`**
- Keyrings, users and grants, anchors, backup and restore (also over a
  damaged file), export and import, rekey and key retirement, seal and
  unseal, unblock and revoke, read-only SQL client.
- Passphrases from the terminal or a file descriptor, JSON audit log,
  English and Portuguese texts, final image on `scratch` with no shell.

**API server `pclited`**
- TLS 1.3 with optional mTLS; login through a one-time X25519 exchange
  (plain passphrase optional), limits before Argon2id, sessions in memory.
- Tables of a JSON policy with grants per table and keys per column;
  read-only SQL console; named queries (the administrator writes the SQL,
  clients send values).
- Several databases per instance, each with its own keys, policy and
  anchors.
- Sealed start: the instance opens only with a typed passphrase (local
  socket, remote exchange or the console's unseal page); permanent seal;
  seal-key backups.
- Access strikes that block a user, revocation by access id, audit of every
  authentication and administration action.
- Web console with its own HTML, CSS and JavaScript and a strict CSP; it
  shows each table's columns, which are encrypted, their blind indexes and
  which of them the user can open.
- Without a certificate, a self-signed one (900 days) is made on the
  first start (names in `PCLITE_TLS_HOSTS`); pclited always serves TLS.
- Web setup of a new instance (`PCLITE_WEB_SETUP=on`): the page
  `/console/setup.html` creates, once, the server keyring under an unseal
  passphrase that is never stored, and the first administrator; without it,
  pclited refuses to start on a new instance and says how to create it.
- Unseal page in the web console (`/console/unseal.html`). The address
  alone opens the console, which goes to the setup of a new instance.
- Writes: background WAL checkpoints (every 1 s, soft limit 64 MB, hard
  limit 1 GB) and a queue of writers per database (`PCLITE_WAL_*`,
  `PCLITE_WRITE_QUEUE`), changed at run time in the console's Settings tab
  or `/v1/settings` and kept in the main database; WAL statistics per
  database. The longest write wait through the API fell from 1.3 s to
  about 50 ms.
- Settings at run time in the console's Settings tab or `/v1/settings`:
  key rotation and re-encryption, session lifetime, strikes, plain login;
  an emergency seal button (`POST /v1/seal`).
- API keys: every user creates keys for their programs in the console's
  API keys tab or `/v1/api-keys`, with their own grants, and revokes them;
  administrators revoke anyone's. Programs send `Authorization: Bearer
  pclk_...` and need neither the login exchange nor the plain login.
- The web setup no longer fills in the name `admin` and refuses it.
- `pclited extract --out FOLDER --insecure-plaintext`: every value of every
  database in clear (JSON Lines per table and a manifest), for recovery and
  analysis; needs the server keyring passphrase and an administrator's name
  and passphrase, the server stopped; audited as insecure.
- Databases created from the console or `POST /v1/databases`, with no
  passphrase: the file key is made by the server and kept in the main
  database.
- Tables pane redesigned: the tables of the database as cards with their
  columns and links; new tables with text, encrypted, link-by-id and
  blind-link columns; a database bar shared by the SQL and Tables tabs.
- Table keys in the console (administrators): count the values under old
  keys, rotate, re-encrypt to the end, with the cost explained.
- Every path of pclited has a default under `/data` (keyring, database,
  users, certificate), so the image starts with no setting.
- New passphrases need 24 characters for the server's secrets and 16 for
  users, at most 512.
- Administration through the API and the web console (grant `admin`):
  create tables, create users, change their grants, unblock and revoke; the
  list of API routes; console tabs SQL, Tables, Users, Settings and API.
- Keys the server manages: no key is ever shown or named; creating a table
  (grant `tables`) needs no passphrase and keeps its keys in the database;
  each user gets the keys of the columns they may open (`decrypt`) in an
  envelope sealed to their own key pair, changed without their passphrase;
  older users are migrated at their first login.
- Key rotation of tables created at run time: by an administrator, when a
  user's decrypt grant is revoked, and by age (`PCLITE_KEY_ROTATION`).
- Re-encryption in verified batches while the table is in use, by hand or
  on a schedule inside the server (`PCLITE_REENCRYPT*`); in the library,
  `policy.ReencryptBatch`, `PendingValues` and `CheckTable`.

**Tools and documentation**
- GitHub Actions workflow over the Compose services; release binaries
  (`dist`) for Linux amd64 and arm64.
- Docker Compose services for build, tests, lint, vulnerability checks,
  fuzzing, benchmarks, a load test, a large re-encryption test, resilience
  tests of the library, the tool and the server, an API load profile, the
  web console check and a trial instance with an end-to-end check.
- Runnable examples, run by the tests: `examples/minimal` (the README),
  `examples/users` (one keyring per person: what each sees, a rotation with
  Merge, access taken away, the file key) and `examples/writers` (many
  writers, the queue, background checkpoints and links between tables).
- README, usage guide, SDK guide, architecture with one file per decision,
  threat model, roadmap, proposals, non-goals and the community files.

[Unreleased]: https://github.com/leecorp-labs/PolyCipherLite/compare/v0.2.1...HEAD
[0.2.1]: https://github.com/leecorp-labs/PolyCipherLite/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/leecorp-labs/PolyCipherLite/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/leecorp-labs/PolyCipherLite/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/leecorp-labs/PolyCipherLite/releases/tag/v0.1.0
