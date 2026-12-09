# D9. Backup and restore

- **Stage:** 3.2 ([ROADMAP](../../ROADMAP.md))
- **Status:** accepted

- Restoring the whole storage to an older copy cannot be told apart from an
  attack by code alone: no memory survives outside the storage. It is a
  declared operation instead (NON-GOALS, 2026-11-30).
- `Backup` copies the database with SQLite's online backup API into a file
  sealed by the same VFS and returns the anchor of the copy, stored with it.
- `Restore` is one call: it checks the backup against that anchor (refusing a
  tampered, swapped or missing file before touching the database), restores
  it and returns the new anchor of the database, which replaces the stored
  one. A database is never left restored but not re-anchored.
- Both emit an `Event` (also on failure) through `BackupOptions.Audit`.
- Limits: the backup is read twice (check, then copy); keep backups where
  only the operator can write. Restore needs exclusive use of the database.
- The command-line tool runs the same operation (`pclite backup`, `pclite restore`).
- Restore over a damaged file (2026-12-03): the in-place restore needs
  SQLite to read the old pages and stops at a damaged one; `pclite restore
  --replace` (server stopped) checks the backup against its anchor first,
  renames the damaged files to `<db>.damaged-<UTC time>` (never deletes
  them) and restores into a new database.
