package aeadvfs_test

import (
	"path/filepath"
	"testing"
)

// "WAL; PRAGMA synchronous=FULL" makes SQLite pad the WAL to the sector size
// after each commit and split the padding frame at the sync point.
var journalModes = []string{"WAL", "WAL; PRAGMA synchronous=FULL", "DELETE"}

func TestManyCommitsWithSyncFull(t *testing.T) {
	name, _ := newVFS(t)
	path := filepath.Join(t.TempDir(), "t.db")
	db := open(t, path, name, "WAL; PRAGMA synchronous=FULL")
	for i := range 40 {
		fill(t, db, i*5, i*5+5)
	}
	_ = db.Close()
	if err := check(open(t, path, name, "WAL"), 200); err != nil {
		t.Fatal(err)
	}
}

func TestRoundTrip(t *testing.T) {
	for _, mode := range journalModes {
		t.Run(mode, func(t *testing.T) {
			name, _ := newVFS(t)
			path := filepath.Join(t.TempDir(), "t.db")
			db := open(t, path, name, mode)
			fill(t, db, 0, rows)
			if err := check(db, rows); err != nil {
				t.Fatal(err)
			}
			_ = db.Close()
			if err := check(open(t, path, name, mode), rows); err != nil {
				t.Fatalf("after reopen: %v", err)
			}
		})
	}
}

func TestNoPlaintextOnDisk(t *testing.T) {
	for _, mode := range journalModes {
		t.Run(mode, func(t *testing.T) {
			name, _ := newVFS(t)
			dir := t.TempDir()
			db := open(t, filepath.Join(dir, "t.db"), name, mode)
			fill(t, db, 0, rows)
			exec(t, db, `DELETE FROM t WHERE id < 10`) // free pages keep old bytes
			if found := leaks(t, dir); len(found) > 0 {
				t.Fatalf("plaintext on disk: %v", found)
			}
			tx, err := db.Begin()
			if err != nil {
				t.Fatal(err)
			}
			exec(t, tx, `UPDATE t SET v = 'x'`) // journal holds original pages
			if found := leaks(t, dir); len(found) > 0 {
				t.Fatalf("plaintext during a write transaction: %v", found)
			}
			_ = tx.Rollback()
		})
	}
}
