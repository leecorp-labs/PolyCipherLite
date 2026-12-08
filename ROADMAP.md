# Roadmap

No version tag is created until the product is validated.

| Stage | Scope | Status |
|---|---|---|
| 0 | Skeleton: license, docs, Dockerfile, Compose, lint and vulnerability tools | done |
| 1 | File spike: `ncruces` with `adiantum` and `xts` | done (see ARCHITECTURE D1.1) |
| 2 | Keyring | done (see ARCHITECTURE D6) |
| 3 | Own VFS with per-page AEAD | done (see ARCHITECTURE D7) |
| 3.1 | Integrity anchor against rollback (approved P4) | done (see ARCHITECTURE D8) |
| 3.2 | Backup and restore with automatic re-anchor | done (see ARCHITECTURE D9) |
| 4 | Column and cell encryption | done (see ARCHITECTURE D10) |
| 5 | Table encryption: one key for all columns of a table | done (see ARCHITECTURE D11) |
| 6 | `database/sql` wrapper with per-table policy; per-user keyrings | done (see ARCHITECTURE D12) |
| 7a | Export/import between formats (re-key, plain SQLite) | done (see ARCHITECTURE D13) |
| 7b | Command-line tool `pclite` and final image | done (see ARCHITECTURE D14) |
| 8 | Hardening | done (see THREAT-MODEL.md) |
| 9a | API server skeleton: `server/` module, TLS 1.3 (optional mTLS), health, audit, locales, image | done (see ARCHITECTURE D15) |
| 9b | Instance opening: server keyring from configuration; `keyring.WithPepper` | done (see ARCHITECTURE D16) |
| 9c | Users and login: passphrase + pepper open the user keyring, expiring sessions, attempt limits before Argon2id | done (see ARCHITECTURE D17) |
| 9d | API resources over `policy` (get, find, insert, update, delete per table), never generic SQL | done (see ARCHITECTURE D18) |
| 9e | Read-only SQL console (`POST /v1/sql`, `pclite sql`): grants enforced, decryption after SQL | done (see ARCHITECTURE D19) |
| 10a | Sealed start (approved P6): opt-in gate, local unseal/seal over a Unix socket | done (see ARCHITECTURE D20) |
| 10b | Remote unseal with a one-time X25519 exchange (`/v1/unseal`, `pclite unseal --server`) | done (see ARCHITECTURE D21) |
| 10c | Permanent seal: once enabled only the typed sealed passphrase opens; enabling while open closes the instance | done (see ARCHITECTURE D22) |
| 10d | User login with the same one-time exchange; plaintext login on by default, `PCLITE_LOGIN_PLAINTEXT=off` for exchange only | done (see ARCHITECTURE D23) |
| 11 | Access strikes (approved P10): improper accesses audited as security events; a limit blocks the user until an administrator unblocks | done (see ARCHITECTURE D24) |
| 12 | Backup modes by seal (approved P11): seal-key backup when the seal is enabled, database key otherwise, plaintext only by explicit opt-in and never with the seal | done (see ARCHITECTURE D25) |
| 13 | Key retirement (approved P3): `keyring.Retire`, page and value key usage, rekey and re-encryption, `pclite rekey` and `pclite keyring retire` | done (see ARCHITECTURE D26) |
| 14 | Web SQL console (approved P12): `/console/` served by `pclited`, own HTML/CSS/JS, strict CSP, exchange login in the browser | done (see ARCHITECTURE D27) |
| 15 | Continuous rollback detection (approved P4b): anchor of every commit, stored before the commit reaches the disk (`aeadvfs.StartContinuous`, `PCLITE_DB_CONTINUOUS_ANCHOR`) | done (see ARCHITECTURE D28) |
| 16 | Revocation by access id (part of P9): `pclite user revoke`, login refused without rotating keys | done (see ARCHITECTURE D29) |
| 17 | Many databases per instance (P9): `/v1/db/{db}/...`, file purpose, policy namespace and anchors per database, grants `<db>.<table>` | done (see ARCHITECTURE D30) |
| 18 | Attached database files (approved P8): `aeadvfs.Attach`, joins across files with one key per file, anchors and backups per file | done (see ARCHITECTURE D31) |
| 19 | Load test (part of P14): plain SQLite, stock Adiantum VFS, aeadvfs, aeadvfs with sealed columns (`docker compose run --rm --build loadtest`) | done (see ARCHITECTURE D32) |
| 20 | Named queries (approved P17): stored in each database, created through the API by query administrators, run by name with values only, web console support | done (see ARCHITECTURE D33) |

## Stage details

**1. File spike**
- No plaintext marker in `.db`, `-wal`, `-journal`, temporary files or backups.
- Document the behavior when one byte is tampered with.
- Benchmark against `mattn/go-sqlite3` + SQLCipher (CGO, bench stage only).
- Record the outcome in [ARCHITECTURE.md](ARCHITECTURE.md) (decision D1).

**2. Keyring**
- KEK from Argon2id or a pluggable provider.
- Per-layer DEKs derived with HKDF, key ids and rotation.

**3. Own VFS with per-page AEAD** (`aeadvfs`)
- Detects tampering, moving and swapping of pages; survives torn WAL frames
  and hot-journal rollback; key rotation page by page.
- Rollback detection: stage 3.1.

**3.1 Integrity anchor**
- HMAC-SHA-512 over the page tags, stored outside the database; detects
  whole-file and single-page rollback to any state before the last anchor.
- Continuous coverage of every commit stays in PROPOSALS P4b.

**4. Column and cell encryption** (`codec`)
- Header with version and key id; AAD = table, column, row key, key id.
- Blind index for equality search; lazy re-encryption after rotation.

**5. Table encryption** (`codec.Table`)
- All columns of a table under the key `table:<name>`, each column with its
  own associated data and blind index; one rotation covers the table.

**7b. Command-line tool** (`pclite`)
- Commands, passphrase input, audit and texts as validated by the user;
  final image on `scratch` with UBI 10 release files, no shell.

**8. Hardening**
- Fuzz targets for every external input (sealed keyrings, sealed values,
  anchor text, database files) and the `fuzz` Compose service.
- `pclite` disables core dumps and is non-dumpable (`internal/harden`).
- Constant-time comparison of secret values (passphrase confirmation,
  `FindBy` match confirmation).
- [THREAT-MODEL.md](THREAT-MODEL.md); full check with golangci-lint,
  govulncheck, osv-scanner and harpia.

**9. API server** (approved PROPOSALS P1, 2026-11-30)
- Generic SQL stays out of the write path. Exception decided by the user
  on 2026-11-30: a read-only console (9e) limited by the same grants.
- Separate module `server/`, binary `pclited`. Order: the instance opens
  first (server keyring, later the seal of P6), only then logins are accepted.
- Login: the user's passphrase, combined with a server secret (pepper)
  available only after the instance opens, opens the user's keyring; a copy
  of the user keyrings is useless offline without the server secret. Attempt
  limits per account and address apply before Argon2id, which would
  otherwise be a denial-of-service lever; failures count as strikes (P10).
- TLS 1.3 always on the server; a reverse proxy re-encrypts to it and
  verifies the server certificate; optional mTLS so the server accepts only
  the proxy. The P6 ephemeral exchange later hides the passphrase from the
  proxy too.

**10. Sealed start** (approved PROPOSALS P6, 2026-11-30)
- Opt-in (`PCLITE_SEAL=on`); off keeps the passphrase file of 9b.
- Sealed: TLS and `/healthz` up, everything else `not_ready` until someone
  types the server keyring passphrase; unsealed state only in memory; a
  restart or `seal` closes it again and wipes keys and sessions.
- Channels: local Unix socket (mode 0600, same user as the service) and a
  remote exchange that keeps the passphrase off TLS-terminating proxies.
- Progressive delay after failures; every attempt audited. Shamir splitting
  stays an option for later.
- User rules (2026-11-30): once enabled the seal is permanent: only the
  typed sealed passphrase opens the instance, never the passphrase file or
  the configuration; enabling it while the instance runs open closes it at
  once. User logins use the same one-time exchange.

## Deferred (revisit before starting)

Nothing deferred: row-as-blob went to NON-GOALS and ATTACH is stage 18
(2026-12-04). Ideas under analysis stay in PROPOSALS.
