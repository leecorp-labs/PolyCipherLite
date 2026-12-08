# Proposals

Ideas under analysis, not yet approved. Approved items move to
[ROADMAP.md](ROADMAP.md); rejected ones move to [NON-GOALS.md](NON-GOALS.md).

## P1. API server (approved 2026-11-30: ROADMAP stage 9)

An HTTP API that receives requests and controls access to the data, shipped
as a subproduct of this repository.

- Separate Go module in `server/` (own `go.mod`), so library users do not pull
  network dependencies. It can move to its own repository later.
- Access control bound to the keyring: a profile without the DEK of a column
  cannot decrypt it, even after passing authorization.
- Exposes resources with a declared policy, never generic SQL.
- Pluggable authentication (e.g. OIDC/JWT), with a simple provider for tests.
- Audit event for every authentication and administrative action, including
  denied ones, built on the library observers (`keyring.WithObserver`).
- Starts only after stages 6 and 7 are stable.

## P4b. Continuous rollback detection (approved 2026-12-01: ROADMAP stage 15)

The integrity anchor (ARCHITECTURE D8) covers states up to the last
`ComputeAnchor`. Covering every commit needs an incremental commitment
(Merkle tree over page tags, O(log n) per page, updated atomically with each
transaction). A hash chain between pages was rejected: changing one page
forces rewriting every following page outside SQLite's journal, and a full
older copy is still a valid chain.

Zero-window variant of the anchor protocol: the VFS sees the new page images
during the commit, before its commit point (WAL commit-frame sync; journal
deletion in rollback mode), so it could compute the pending anchor there and
hand it to a callback that stores it durably before the commit proceeds. On
open, the previous or the pending anchor must match; nothing is left
unverifiable. Needs an in-memory tag table (16 bytes per page). Computing it
by SQL inside the transaction is not possible: the ncruces build has no
`sqlite_dbpage` (checked 2026-11-29).

## P3. Key retirement (keyring) (approved 2026-12-01: ROADMAP stage 13)

Remove a data key from a purpose once no ciphertext uses it (after
re-encryption), so a leaked old KEK-sealed copy is the only place it remains.
Needs a way to prove no data still references the key id.

## P6. Sealed start and unseal (approved 2026-11-30: ROADMAP stage 10)

User request, 2026-11-30. **Opt-in:** only when seal is enabled in the
configuration. With seal disabled (the default), the service opens normally
with the configured key, as today (keyring sealed under a `Wrapper` or a
passphrase from configuration). With seal enabled, the service starts sealed:
no keyring, no database open. It opens only after an authorized person
types the passphrase into the running service (`keyring.OpenWithPassphrase`
is the unseal step).

- **CLI:** the passphrase comes through a local channel owned by the service
  user (e.g. a Unix socket), never as a command-line argument.
- **Web portal:** per page load the service creates a one-time X25519 key
  pair; the browser creates its own (WebCrypto, native, no external library),
  derives a shared key, encrypts the passphrase with AES-GCM bound to a
  one-time session id (no replay) and sends it. The session expires in
  seconds. Gain: the passphrase is not visible to reverse proxies, load
  balancers or logs that terminate TLS before the service. It runs on top of
  TLS, never instead of it, and cannot protect against a compromised service
  (it serves the page).
- Required: attempt limits with progressive lockout; an audit event for every
  attempt, including failures; strict CSP on the portal; unsealed state only
  in memory (a restart seals again); a manual re-seal command that wipes keys;
  UI texts in `locales/`.
- Option: split the unseal key among operators (Shamir, e.g. 3 of 5).

## P8. Another database file attached with ATTACH (approved 2026-12-04: ROADMAP stage 18)

User request, 2026-11-30, done 2026-12-04. ATTACH attaches a database
file to a connection; its tables become reachable as a consequence. Details:
ARCHITECTURE D31.

## P9. Multiple users and multiple databases per instance (approved: ROADMAP stages 16 and 17)

Done: revocation by access id (stage 16, 2026-12-01) and many databases in
one instance (stage 17, 2026-12-02, user chose named routes).

User request, 2026-11-30: prepare for many users with their own keys, and
for many databases in one instance (through `ATTACH`, P8), managed from the
web portal and the CLI (P1, P6). Ready in the library today:
- per-user keyrings: `keyring.Share` copies only the granted purposes
  (columns, tables, databases as `file:<db>`), audited, sealed per user;
- `policy.New(db, p, userKeyring)` enforces it per column (`ErrNoAccess`,
  audited); `aeadvfs` opens only the databases whose `file:` purpose the
  user's keyring holds.

To design with P1:
- users, roles and grants stored by the server; a grant = a set of purposes;
  the server rebuilds a user's keyring with `Share` and seals it with the
  user's passphrase (or the unseal flow of P6);
- one instance, many databases: one `aeadvfs` registration and `file:<db>`
  purpose per database, attached per session according to the user's grants;
  anchors and backups per database file;
- revocation: rotate the purposes the user had and re-encrypt (`codec.Reencrypt`,
  `VACUUM` for files), then re-share to the remaining users;
- CLI and web: same operations (create user, grant, revoke, rotate, list
  audit), texts in `locales/`, every action audited including refusals.
- Fine-grained grants (user, 2026-11-30): when a user is created and the
  tables they may access are listed, each table also states whether the user
  receives the keys to decrypt it. A grant is (table or column, permission,
  key access): a user may see a table's rows and plaintext columns without
  holding the keys of its encrypted columns.
- Revocation (user, 2026-11-30): each user gets an access id per instance;
  revoking that id blocks the user at the server, before any request reaches
  the database, without rotating keys. Key rotation stays necessary only when
  the user may hold a copy of the keys outside the server (an exported
  keyring, direct file access).

## P10. Access strikes (approved 2026-11-30: ROADMAP stage 11)

User request, 2026-11-30. A user trying to read or write a table or column
without its key gets a strike for improper access, logged as a **security**
event. Decisions (thresholds, unblock, alerting): ARCHITECTURE D24.

## P11. Backup modes by seal and key (approved 2026-12-01: ROADMAP stage 12)

User request, 2026-11-30:
- **Seal enabled:** the backup is encrypted with the seal key, not with the
  database keys. Making it requires both the seal key and access to the
  database.
- **Seal disabled:** the backup holds the data encrypted with the database
  keys (current `aeadvfs.Backup`).
- **No seal and no key:** two explicit warnings, first "no seal", then "no
  key"; only then the data is exported in plaintext, and the operation is
  recorded in the audit log as an insecure event. It must be an explicit
  opt-in, never a default or a fallback after an error.

## P12. Web SQL console (approved 2026-12-01: ROADMAP stage 14)

User request, 2026-11-30: a DBeaver-like screen (SQL editor, result grid,
table list) over the read-only console of stage 9e. Needs the web portal:
vendored JS and CSS (no CDN), strict CSP, texts in `locales/`, the same
grants and audit as `POST /v1/sql`.


## P13. Offline decryption of sealed values (`pclite dump --policy`) (in analysis, risky)

Raised 2026-12-03 by the recovery scenarios (THREAT-MODEL, "Who recovers
what"): `pclite` opens the file layer but no command decrypts sealed column
values, so recovering them in a disaster needs the server running or code
using the library. Idea: a command that, with the server keyring and the
policy, writes a plaintext copy of every value, with the two warnings, an
insecure audit record, and refused while the seal is enabled.

User's concern (2026-12-03): it is dangerous. A ready-made offline decryption
tool makes offline attacks easier: whoever copies the keyring file and the
database can guess the passphrase on their own machine and get every value in
clear at once, with no server limits, delays or audit in the way. Open points
before deciding: whether to build it at all; if so, how to keep the guessing
costly (Argon2id cost, a key split or a hardware factor) and how to tie it to
a declared, audited recovery. Not to be implemented until the user decides.

## P14. Load test and a tuned ncruces WASM build (load test approved: ROADMAP stage 19)

User decision, 2026-12-04: only the load test now (plain SQLite, ncruces
with its stock Adiantum VFS, and this project's layers, compared on reads and
writes); the tuned build and the writers come later.

User request, 2026-12-04: make the embedded SQLite as fast as possible,
validated by a real load test before anything is promoted.
- Load test first: a Compose service that runs a realistic mix (concurrent
  reads, writes in batches, API calls, login) against `pclited` and the
  library, with CPU and memory profiles, so each change is measured against
  the same baseline. Known numbers (ARCHITECTURE D1): writes cost about
  1.5x plain SQLite and about 1.2x native SQLCipher; cached reads cost the
  same.
- A tuned SQLite WASM build for ncruces/go-sqlite3 (it accepts a custom
  build): compile options for the features the project uses (omit the
  rest), default cache size, memory statistics off, and other flags
  measured one by one. Keeps the pure Go binary (no CGO).
- Tuning to measure in the same run: page cache size per connection,
  `synchronous=NORMAL` where the continuous anchor is off, checkpoint
  thresholds, prepared statements in `policy`.
- Writers (one write connection with a queue that groups commits, readers
  sized to the cores; more files for parallel writers) are to be tested
  later, as the user decided.

## P15. Choice of encryption layers per database (future)

User decision, 2026-12-04: keep the current layers (both, always); changing
ciphers costs a reimplementation per option. Possible later: cipher
profiles by protection level (lighter, heavier). Nothing to build now.

User request, 2026-12-04: when a database is created, choose its layers:
the per-page AEAD (XChaCha20-Poly1305 in the reserved bytes), the Adiantum
layer over the whole file, or both (today, always both). A flag picks the
mode; both together give the most protection.
- What each layer gives (to weigh the cost): the AEAD gives integrity
  (tampering, moved pages, rollback through anchors and the continuous
  anchor, key ids for rotation and retirement) and confidentiality of page
  contents. Adiantum hides everything else: SQLite file and WAL headers,
  page numbers and commit sizes in WAL frames, journal records; it is also
  the only layer on temporary files today.
- AEAD only: drops the second pass over every page; WAL and journal headers
  stay readable (structure, not content); temporary files still need a
  layer of their own. Estimated cost: moderate (VFS stacking, temp files,
  tests of every recovery path in the new mode).
- Adiantum only: the stock ncruces VFS. Small to build, but no integrity:
  no tamper detection by design, no anchors, no continuous anchor, no key
  retirement; every such feature must refuse this mode. Estimated cost:
  small to build, large to explain and guard.
- The mode must be recorded where opening can check it (keyring purpose
  options or a sealed descriptor), so a file is never opened in the wrong
  mode, and changing mode is an export (re-encrypt) operation.
- To decide with the load test (P14): how much the second layer really
  costs.

## P16. Own SQLite build as a separate project (future)

User decision, 2026-12-04: later, in another project (changes to the SQLite
build used by ncruces).

User request, 2026-12-04: after P14, maintain an own SQLite build (WASM
first, for ncruces) in a separate project, tuned for this workload, and
consume it here. Research items to evaluate there, not here: SQLite
experimental branches with more than one writer (`begin-concurrent`,
`wal2`, `hctree`), larger page sizes, and a native (CGO) variant for
comparison only. The pure Go, no-CGO binary of this project stays the
default (ARCHITECTURE D1).

## P17. Named queries: the administrator writes the SQL, clients send values (approved 2026-12-06: ROADMAP stage 20)

User request, 2026-12-04, with storage and creation through the API by an
authenticated administrator, and the console kept for the administrator.
Done 2026-12-06: ARCHITECTURE D33, README "Named queries". On base64 for
the SQL text: not needed, the JSON body carries any character safely, and
base64 would make the audit unreadable and protect nothing.
