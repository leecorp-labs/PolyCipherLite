// Package filespike holds the stage 1 spike: tests and benchmarks that
// characterize the stock encrypting VFSs of ncruces/go-sqlite3 ("adiantum"
// and "xts") before the project builds its own file layer.
//
// It has no production code. The tests check, for each VFS and journal mode,
// that no plaintext reaches the database file, the WAL, the rollback journal
// or a backup, and record the gaps (rollback and tampering are not detected).
// The outcome is recorded in ARCHITECTURE.md (decision D1).
package filespike
