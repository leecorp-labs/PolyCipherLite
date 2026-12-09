# D1. SQLite driver: `ncruces/go-sqlite3`

- **Stage:** — ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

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

## Spike findings (stage 1)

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
