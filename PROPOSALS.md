# Proposals

Ideas under analysis, not yet decided. An approved proposal becomes a stage
in [ROADMAP.md](ROADMAP.md) and a decision in
[docs/decisions/](docs/decisions/); a rejected one moves to
[NON-GOALS.md](NON-GOALS.md). Numbers are never reused: proposals that were
built are gone from this file (P1, P3, P4, P4b, P6, P8 to P12, P17, P20, P21 and P23;
see the ROADMAP), and P5 and P7 are non-goals.

| Proposal | State |
|---|---|
| [P13. Offline decryption of sealed values](#p13-offline-decryption-of-sealed-values) | in analysis, risky |
| [P14. Performance after the load test](#p14-performance-after-the-load-test) | future (the load test is stage 19) |
| [P15. Cipher profiles per database](#p15-cipher-profiles-per-database) | future |
| [P16. Own SQLite build, as a separate project](#p16-own-sqlite-build-as-a-separate-project) | future |
| [P18. Split unseal passphrase](#p18-split-unseal-passphrase) | idea |
| [P19. Pluggable authentication](#p19-pluggable-authentication) | idea |
| [P22. Drop a whole purpose from a keyring](#p22-drop-a-whole-purpose-from-a-keyring) | idea |

## P13. Offline decryption of sealed values

Raised 2026-12-03 by the recovery scenarios ([THREAT-MODEL](THREAT-MODEL.md),
"Who recovers what"): `pclite` opens the file layer, but no command decrypts
sealed column values, so recovering them in a disaster needs the server
running or code using the library. Idea: `pclite dump --policy`, which, with
the server keyring and the policy, writes a plaintext copy of every value,
with the two warnings and an insecure audit record, refused while the seal
is enabled.

Concern: it is dangerous. A ready-made offline decryption tool makes offline
attacks easier: whoever copies the keyring file and the database can guess
the passphrase on their own machine and get every value in clear at once,
with no server limits, delays or audit in the way. Guessing offline is
possible today with the library; the tool would make it effortless. Open
points: whether to build it at all; if so, how to keep guessing costly
(Argon2id cost, a split key, a hardware factor) and how to tie it to a
declared, audited recovery. Not to be built until decided.

## P14. Performance after the load test

The load test is built (stage 19, [D32](docs/decisions/D32-load-test.md)):
the file layer keeps about 76% of plain SQLite reads, and the value layer is
the largest cost. Next, each measured against the same baseline:

- The value layer first: fewer allocations, prepared statements in
  `policy`.
- A tuned SQLite WASM build for ncruces/go-sqlite3 (it accepts a custom
  build): compile options for the features the project uses, default cache
  size, memory statistics off, each flag measured on its own. Keeps the pure
  Go binary (no CGO).
- Settings: page cache size per connection, `synchronous=NORMAL` where the
  continuous anchor is off, checkpoint thresholds.
- Writers: one write connection with a queue that groups commits, readers
  sized to the cores, more files for parallel writers. Measured 2026-12-11 in
  the library (`rekeytest`, no network): with 2 writers at full speed the
  longest write waited 3 to 7 seconds while the others went on. (Waits of
  30 to 150 seconds seen through pclited the same day came from TCP
  retransmissions on the test host's container network, not from SQLite.)
- A load profile of the API itself: built (`pcl-serverkill load` and
  `load-reencrypt`, see docs/DEVELOPMENT.md). Measured 2026-12-12, 10,000
  rows, 8 clients through TLS, on a shared host:

  | Operation | req/s | p99 | longest | during re-encryption: req/s, p99, longest |
  |---|---|---|---|---|
  | read a row | 5,630 | 4.0 ms | 71 ms | 6,264, 3.7 ms, 13 ms |
  | find by sealed column | 5,165 | 4.1 ms | 7 ms | 5,678, 3.8 ms, 10 ms |
  | update a row | 4,482 | 10.4 ms | 1.3 s | 1,682, 34 ms, 71 ms |
  | insert a row | 1,938 | 18.2 ms | 0.6 s | 932, 42 ms, 79 ms |
  | SQL console | 7,147 | 3.5 ms | 7 ms | 7,269, 3.4 ms, 6 ms |
  | login | 1 per second by design | 65 ms | | (Argon2id, and per-user limits) |

  Reading is not slowed by re-encryption. Writing runs at about half the
  rate while a re-encryption runs without pause (the console's button, or
  a table always rotated), with p99 near 35 ms. Without it, a few writes
  wait 0.6 to 1.3 s while the others go on: writers take SQLite's single
  write lock in no order (the queue below would serve them in turn).
- Why some writes wait long, measured 2026-12-12 (`docker compose run
  --rm --build rekeytest pcl-rekey writers`: 8 writers and 4 readers, 100,000
  rows, 20 s per case, library only):

  | Case | writes/s | p99 | longest | read p99 |
  |---|---|---|---|---|
  | as pclited does it | 4,796 | 23 ms | 11.0 s | 1.0 ms |
  | writers queued in the process | 1,915 | 88 ms | 0.5 s | 0.7 ms |
  | checkpoints in the background | 5,043 | 24 ms | 77 ms | 0.9 ms |
  | queued + background checkpoints | 4,378 | 4.2 ms | 12 ms | 0.9 ms |

  The long waits come mostly from the WAL checkpoint, which SQLite runs
  inside whichever write commits past 1,000 pages: that request pays for
  copying (and sealing) the WAL into the file, while the others wait for
  the lock. Moving checkpoints to a background task (`wal_autocheckpoint=0`
  and a passive checkpoint every second) takes the longest wait from 11 s
  to 77 ms at the same rate; adding a queue of writers serves them in turn
  (p99 4.2 ms). Reads stay unaffected in every case. The WAL grows while
  long readers keep a passive checkpoint from finishing, so it is bounded
  too. Done as stage 27 ([D41](docs/decisions/D41-background-checkpoints-and-write-queue.md)):
  checkpoint every 1 s, soft limit 64 MB, hard limit 1 GB, queue on, all
  changed at run time from the web console. Through the API afterwards
  (same profile, 10,000 rows, 8 clients, three runs):

  | Operation | req/s | p99 | longest |
  |---|---|---|---|
  | read a row | 6,474 to 6,623 | 3.5 ms | 82 ms |
  | find by sealed column | 5,868 to 6,020 | 3.6 ms | 7 ms |
  | update a row | 6,900 to 7,191 (was 4,482) | 2.6 ms (was 10.4) | 50 ms (was 1.3 s) |
  | insert a row | 3,840 to 3,924 (was 1,938) | 3.7 ms (was 18.2) | 7 ms (was 0.6 s) |
  | SQL console | 5,893 to 7,158 | 6.5 to 9.8 ms | 17 ms |

  In 2 of 12 runs one request waited 6 to 11 s and failed on the client,
  with no forced truncate on the server (`forced` 0): not explained yet;
  the TCP retransmissions of the test host's network are the first
  suspect (hypothesis, not measured).
- Monitoring: no metrics endpoint yet; planned as stage 29 of the
  [ROADMAP](ROADMAP.md) (Prometheus metrics and pprof profiles).

## P15. Cipher profiles per database

Today every database has both layers: the per-page AEAD (XChaCha20-Poly1305
in the reserved bytes) and Adiantum over the whole file. Kept as it is for
now: each new option costs a reimplementation and its own tests. Possible
later: profiles by protection level, chosen when a database is created.

What each layer gives, to weigh any profile:

- The AEAD gives integrity (tampering, moved pages, rollback through the
  anchors, key ids for rotation and retirement) and the confidentiality of
  page contents.
- Adiantum hides the rest: SQLite file and WAL headers, page numbers and
  commit sizes in WAL frames, journal records; it is also the only layer on
  temporary files.
- AEAD only would drop the second pass over every page; WAL and journal
  headers would stay readable (structure, not content), and temporary files
  would need a layer of their own. Moderate cost.
- Adiantum only is the stock ncruces VFS: small to build, but without
  integrity; every integrity feature would have to refuse it.
- The profile must be recorded where opening can check it, so a file is
  never opened with the wrong one; changing profile is an export.
- The load test measures the cost of the second layer (about 7% on reads).

## P16. Own SQLite build, as a separate project

After P14: an own SQLite build (WASM first, for ncruces), tuned for this
workload and maintained in a separate project, then consumed here. To study
there, not here: SQLite branches with more than one writer
(`begin-concurrent`, `wal2`, `hctree`), larger page sizes, and a native
(CGO) variant for comparison only. The pure Go binary of this project stays
the default ([D01](docs/decisions/D01-sqlite-driver-ncruces-go-sqlite3.md)).

## P18. Split unseal passphrase

From the seal design (stage 10): split the unseal secret among operators
(Shamir, for example 3 of 5), so no single person opens a sealed instance.
Needs a way to collect the shares through the local socket or the exchange,
with the same delays and audit.

## P19. Pluggable authentication

From the server design (stage 9): authentication by an external identity
provider (OIDC/JWT) next to the passphrase. The passphrase also opens the
user keyring, so an external login alone cannot decrypt sealed columns; the
design must say where the user's key material comes from (for example a
`keyring.Wrapper` backed by a KMS).

## P22. Drop a whole purpose from a keyring

Raised 2026-12-09 while answering how to erase one tenant of a
one-file-per-tenant setup. With one keyring per tenant, erasing is deleting
that keyring (and its copies in backups), which needs nothing new. With a
shared keyring there is no way to remove one purpose: `Retire` refuses the
active key and `Wipe` clears every purpose. Idea: `Keyring.Drop(purpose)`,
audited, clearing every key of the purpose. Generic improvement; no current
user needs it.
