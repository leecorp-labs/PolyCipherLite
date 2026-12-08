package filespike_test

import (
	"database/sql"
	"path/filepath"
	"slices"
	"testing"
)

// TestBaselineLeaks proves the scanner works: without encryption, the
// markers are visible in the WAL, the database file, the rollback journal
// and the free pages of deleted rows.
func TestBaselineLeaks(t *testing.T) {
	t.Run("wal", func(t *testing.T) {
		dir := t.TempDir()
		db := openDB(t, filepath.Join(dir, "t.db"), "", "", "WAL")
		writeMarkers(t, db)
		if len(leaks(t, dir)) == 0 {
			t.Fatal("expected plaintext in the WAL of an unencrypted database")
		}
		mustExec(t, db, `PRAGMA wal_checkpoint(TRUNCATE)`)
		found := leaks(t, dir)
		if !slices.Contains(found, "t.db: "+deletedMarker) {
			t.Fatalf("expected the deleted row in free pages, got %v", found)
		}
	})
	t.Run("journal", func(t *testing.T) {
		dir := t.TempDir()
		db := openDB(t, filepath.Join(dir, "t.db"), "", "", "DELETE")
		writeMarkers(t, db)
		found := journalLeaksDuringWrite(t, db, dir)
		if len(found) == 0 {
			t.Fatal("expected plaintext in the rollback journal")
		}
	})
}

// TestNoPlaintextOnDisk checks every encrypted VFS and journal mode: no
// marker in the database, WAL, shared memory or rollback journal.
func TestNoPlaintextOnDisk(t *testing.T) {
	for _, vfsName := range encryptedVFSs {
		t.Run(vfsName+"/wal", func(t *testing.T) {
			dir := t.TempDir()
			db := openDB(t, filepath.Join(dir, "t.db"), vfsName, newKey(t), "WAL")
			writeMarkers(t, db)
			if found := leaks(t, dir); len(found) > 0 {
				t.Fatalf("plaintext with data in the WAL: %v", found)
			}
			mustExec(t, db, `PRAGMA wal_checkpoint(TRUNCATE)`)
			if found := leaks(t, dir); len(found) > 0 {
				t.Fatalf("plaintext after checkpoint: %v", found)
			}
			assertOnlyFiles(t, dir, "t.db", "t.db-wal", "t.db-shm")
		})
		t.Run(vfsName+"/journal", func(t *testing.T) {
			dir := t.TempDir()
			db := openDB(t, filepath.Join(dir, "t.db"), vfsName, newKey(t), "DELETE")
			writeMarkers(t, db)
			if found := journalLeaksDuringWrite(t, db, dir); len(found) > 0 {
				t.Fatalf("plaintext in the rollback journal: %v", found)
			}
			if found := leaks(t, dir); len(found) > 0 {
				t.Fatalf("plaintext in the database file: %v", found)
			}
		})
	}
}

// journalLeaksDuringWrite scans dir while a write transaction is open, so the
// rollback journal holds original pages, then rolls the transaction back.
func journalLeaksDuringWrite(t *testing.T, db *sql.DB, dir string) []string {
	t.Helper()
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	mustExec(t, tx, `UPDATE secrets SET payload = 'overwritten'`)
	assertHasFile(t, dir, "t.db-journal")
	return leaks(t, dir)
}

func assertOnlyFiles(t *testing.T, dir string, allowed ...string) {
	t.Helper()
	for _, name := range fileNames(t, dir) {
		if !slices.Contains(allowed, name) {
			t.Errorf("unexpected file %q (temporary file on disk?)", name)
		}
	}
}

func assertHasFile(t *testing.T, dir, name string) {
	t.Helper()
	if !slices.Contains(fileNames(t, dir), name) {
		t.Fatalf("expected %s to exist, got %v", name, fileNames(t, dir))
	}
}
