# Non-goals

What the project decided **not** to do, each item with date and reason.
Only the maintainers reopen an item.

## In-file write zones (2026-11-29)

Splitting the database file into rotating zones (for example 4 zones, 3 for
writes and 1 spare for page control) inside the VFS.

**Reason:** SQLite addresses page N at a fixed offset; hiding zones requires a
VFS-level page map updated atomically on every commit and recovered after a
crash, i.e. a second journal under SQLite's own journal or WAL, which already
provide the spare append zone. It breaks the file layout seen by backup,
VACUUM and tools, puts every read through the map, risks data loss on a map
bug, and adds nothing to integrity or confidentiality. (Was PROPOSALS P5.)

## Detecting a whole-storage rollback as an attack without external state (2026-11-30)

Telling, from inside the storage alone, that the database, its anchor and
everything stored with them were all put back to an older consistent copy.

**Reason:** impossible without some memory outside the restored storage: the
verifier only sees bytes of a state that was valid. Such a rollback is treated
as a full restore, a declared and audited operation (`aeadvfs.Restore`, which
re-anchors in the same call); any partial rollback is still detected.

## Hiding which encrypted values are NULL (2026-11-30)

Making a NULL in an encrypted column indistinguishable from a value.

**Reason:** not relevant: knowing that a field is
empty reveals no content. NULL is stored as NULL (`policy`, [D12](docs/decisions/D12-sql-wrapper-with-a-declared-policy-policy.md)),
which keeps SQL `IS NULL` working.

## Whole row as one encrypted blob (2026-12-03)

Sealing a whole row (for example as JSON) into a single encrypted value, so
the column list and field sizes are hidden.

**Reason:** it leaves the SQL model, where data lives in
fields (columns), not in opaque rows; SQLite could no longer select, filter
or index anything but the row key. A JSON document that must stay secret is a
field: store it in one encrypted column (`codec`, `policy` with
`Encrypted: true`), next to the searchable columns. (Was PROPOSALS P7.)
