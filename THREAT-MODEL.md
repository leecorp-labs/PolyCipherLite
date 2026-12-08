# Threat model

What PolyCipherLite protects, against whom, and what the operator must do.
Design details are in [ARCHITECTURE.md](ARCHITECTURE.md) (decisions D1-D14).
Not reviewed by third parties yet.

## Assets

- Database content: rows, schema, indexes, free pages, WAL and journal.
- Keys: data keys in keyrings, the KEK (passphrase or `Wrapper`), anchors.
- Audit records (they carry no keys, passphrases or data).

## Adversaries and guarantees

| Adversary | Can | Guarantee |
|---|---|---|
| Reads a copy of the files (stolen disk, leaked backup, copied file) | read every byte at rest | No plaintext: file layer (`aeadvfs`) seals every page of the database, WAL and journal; temporary files are encrypted with random keys. Values sealed by `codec` stay sealed even after the file layer is opened. |
| Writes the files (tampering) | change, move, swap or truncate bytes or pages | Any changed, moved or swapped page fails with `IOERR_DATA`; values moved between rows, columns or tables fail with `ErrTampered`; a changed sealed keyring fails with `ErrWrongKey`. |
| Writes the files (rollback) | put back older valid pages or files | Detected against the last anchor (`VerifyAnchor`), whole file or single pages. With the continuous anchor (`PCLITE_DB_CONTINUOUS_ANCHOR`, D28) every commit is covered; without it, changes after the last anchor are not. Rolling the whole storage back, anchor included, is undetectable by design and is handled as a declared, audited restore (NON-GOALS). |
| Holds an open connection, a dump or a log, without a column's key | run SQL, read dumps | Columns sealed by `codec` stay unreadable; `policy` refuses access without the key (`ErrNoAccess`, audited). |
| A user with a shared keyring | use the keys they were given | Only the shared purposes; revoking requires rotating and re-encrypting (or, with the future server, revoking the access id: PROPOSALS P9). |
| Copies the user keyrings of the server | guess passphrases offline | Impossible without the pepper, derived from the server keyring and present only in an open instance (`keyring.WithPepper`). Replacing a user keyring with one sealed without the pepper is refused. |
| Guesses passphrases online at `/v1/login` | send many logins | Limits per address and per user before Argon2id, a cap on concurrent derivations, same answer and cost for unknown users, every failure audited. |
| Reads or replays logins at a TLS-terminating proxy | steal user passphrases | One-time exchange bound to the user (D23); each message works once, for one user, for 60 s. Starts are limited per address; a flood from many addresses can fill the 256 pending slots for a minute. |
| Logged-in user probes tables, columns or the console beyond their grants | map or reach data they should not | Every improper access is a security event; the strike limit ends the user's sessions and blocks logins until an administrator unblocks over the local socket (D24). |
| Injects script into the web console | steal the session token | Strict CSP (own scripts only, no inline), values written as text, token only in page memory; the page has no more power than the API client it is. |
| Query administrator writes a query that returns too much | expose rows or columns to users granted the query | Trusted role, like the console's grants: only `queries` users write queries, every change is audited with its SQL; queries are read-only and can never open a sealed value without the caller's key. |
| Edits a user's grants file | raise a user's role on a table | The file is authenticated with a key from the server keyring and bound to the user; any change refuses the login and is audited. Keys are still needed to decrypt. |
| A user with the SQL console | run SELECTs | Only the tables with `read`, only reading (`query_only` and an SQLite authorizer); sealed columns open only with the user's keys. Sees plaintext columns, blind indexes and row counts of those tables, as the table routes do. Query text audited. |
| Reaches the unseal socket | guess the server passphrase | Same user only (file mode 0600 and SO_PEERCRED); growing delay after each failure, up to 5 minutes; every attempt audited. |
| Reaches the remote unseal routes | guess the passphrase, read it at a proxy, replay a message | Growing delay and audit as for the socket; the passphrase is encrypted to a one-time X25519 key, so a TLS-terminating proxy cannot read it; each exchange is single use and expires in 60 s. Flooding `start` can keep it busy (16 pending) for a minute: the local socket still works. |
| Steals a session token | replay it | Valid until logout, idle expiry or 8 h; tokens are random and stored only as hashes. TLS keeps them off the wire. |
| Several snapshots of the files | compare them | `aeadvfs` uses a random nonce per page write: rewritten pages look new. The stock deterministic VFSs reveal which pages changed. |

## Who recovers what

Checked end to end by `server/internal/scenario` (2026-12-03).

| Who | Recovers | Does not recover |
|---|---|---|
| Administrator with the server keyring passphrase | Everything: creates a user with every key and grant, or reads offline through the library with the server keyring. | — (this passphrase is the master secret; the seal makes it a typed secret) |
| Administrator with only the unseal socket | Nothing: the socket opens, closes, enables the seal, unblocks and revokes; no op returns data. | Any data |
| `pclite` with the server keyring passphrase | The file layer: verify, anchor, backup, restore, export, rekey. A plaintext export keeps sealed columns sealed; plain columns come out in clear. | Sealed column values (no command decrypts them) |
| A user with some grants | The tables of their roles, the columns of their keys; the rest answers `forbidden`, `no_key` or `[encrypted]`, and counts as strikes. | Other tables or columns; their keyring file is useless offline without the instance pepper, and even with it holds no file key |
| Anyone, with damaged data | Damage is detected, never served: a changed byte stops the opening or the read, a value moved to another row fails to decrypt (`integrity`). A backup checked against its anchor brings the data back (`pclite restore`, or `--replace` over a damaged file, which is kept aside). | Data changed after the last backup, when the file is damaged |

## Not covered

- **Process memory.** SQLite works on plaintext pages; keys live in memory
  while in use. Root, a debugger or a memory dump of the host sees them.
- **A compromised application or service.** It holds the keys it uses.
- **Blind-index repetition.** Equal values in an indexed column have equal
  indexes: an observer learns which rows share a value, not the value.
- **NULL and sizes.** NULL stays NULL (NON-GOALS); a sealed value is its
  plaintext length plus 47 bytes.
- **Search beyond equality** on sealed columns (ORDER BY, LIKE, ranges).
- **Account lockout as denial of service.** Five wrong passphrases lock a
  user for 15 minutes, also for an attacker who only knows the name. A
  stolen session token can also be used to collect strikes and block its
  user (until unblocked).
- **User passphrases inside a TLS-terminating proxy** for clients that send
  the plain passphrase, accepted while `PCLITE_LOGIN_PLAINTEXT=on` (the
  current default); `off` leaves only the one-time exchange (stage 10d).
  The server unseal always uses the exchange (stage 10b). The session token still travels
  inside TLS and is visible to such a proxy.

## Operation

- **Core dumps and swap.** `pclite` disables core dumps and marks itself
  non-dumpable (Linux). Applications using the library should do the same
  (`internal/harden` shows how), run with encrypted swap or none, and disable
  hibernation on hosts that hold keys.
- **Temporary files.** Prefer `PRAGMA temp_store=memory`.
- **One purpose per database file**, so pages of two files cannot be swapped.
- **Keyrings and anchors** belong outside the database's storage: what lives
  with the database can be rolled back with it.
- **Backups** belong where only the operator writes: `Restore` reads the
  backup twice (check, then copy).
- **Passphrases** never on the command line or in environment values;
  `pclite` reads them from the terminal or a file descriptor. The server
  passphrase file (unsealed mode) must be mode 0600 and live in the server's
  volume only; whoever reads it opens the instance. With `PCLITE_SEAL=on`
  there is no passphrase file: someone types it through the unseal socket
  (same user only) and a restart seals again.
- **Audit** every refusal and every insecure operation as a security event
  (`Event.Insecure`, severity `security` in `pclite`).
- **Plaintext export** only with explicit opt-in, recorded as insecure.

## Verification

- Tests with the race detector, fuzzing (`docker compose run --rm fuzz`),
  golangci-lint, govulncheck, osv-scanner and harpia (README, Development).
- Report vulnerabilities as described in [SECURITY.md](SECURITY.md).
