package aeadvfs_test

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/aeadvfs"
)

// TestKeyUsageAndRekey: after a rotation pages use both keys (rollback
// journal: old pages stay as they are); Rekey moves every page to the
// active key and returns an anchor that verifies.
func TestKeyUsageAndRekey(t *testing.T) {
	ctx := context.Background()
	name, r := newVFS(t)
	path := filepath.Join(t.TempDir(), "t.db")
	db := open(t, path, name, "DELETE")
	fill(t, db, 0, 100)
	if _, err := r.Rotate(purpose); err != nil {
		t.Fatal(err)
	}
	fill(t, db, 100, rows)
	if usage := keyUsage(t, db); usage[1] == 0 || usage[2] == 0 {
		t.Fatalf("usage after rotation = %v, want both keys", usage)
	}
	a, err := aeadvfs.Rekey(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if usage := keyUsage(t, db); usage[1] != 0 || usage[2] == 0 {
		t.Fatalf("usage after rekey = %v", usage)
	}
	if err := aeadvfs.VerifyAnchor(ctx, db, a); err != nil {
		t.Fatalf("anchor after rekey: %v", err)
	}
	if err := check(db, rows); err != nil {
		t.Fatal(err)
	}
}

func keyUsage(t *testing.T, db *sql.DB) map[uint32]int {
	t.Helper()
	usage, err := aeadvfs.KeyUsage(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	return usage
}

// TestRekeyPagesInUse: with a writer at work, RekeyPages moves every page to
// the new file key where Rekey cannot settle its anchor.
func TestRekeyPagesInUse(t *testing.T) {
	name, r := newVFS(t)
	db := open(t, filepath.Join(t.TempDir(), "a.db"), name, "WAL")
	db.SetMaxOpenConns(4)
	fill(t, db, 0, rows)
	if _, err := r.Rotate(purpose); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := rows; ; i++ {
			select {
			case <-stop:
				return
			default:
				_, _ = db.Exec(`INSERT INTO t (id, v) VALUES (?, ?)`, i, value(i))
			}
		}
	}()
	err := aeadvfs.RekeyPages(context.Background(), db)
	close(stop)
	<-done
	if err != nil {
		t.Fatal(err)
	}
	if err := aeadvfs.RekeyPages(context.Background(), db); err != nil { // writes after the first pass
		t.Fatal(err)
	}
	usage, err := aeadvfs.KeyUsage(context.Background(), db)
	if err != nil || usage[1] != 0 || usage[2] == 0 {
		t.Fatalf("usage %v %v", usage, err)
	}
}

// TestRekeyUsesTempFile: the copy a rekey builds goes to a temporary file,
// in SQLITE_TMPDIR, even with temp_store=memory (in memory it would be
// limited to 256 MiB): an unusable directory makes it fail.
func TestRekeyUsesTempFile(t *testing.T) {
	name, r := newVFS(t)
	db := open(t, filepath.Join(t.TempDir(), "a.db"), name, "WAL") // temp_store=memory

	// about 6 MB: more than the page cache, so the copy spills to its file
	const many = 20000
	fill(t, db, 0, many)
	if _, err := r.Rotate(purpose); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SQLITE_TMPDIR", filepath.Join(t.TempDir(), "missing"))
	if err := aeadvfs.RekeyPages(context.Background(), db); err == nil {
		t.Fatal("rekey did not use a temporary file")
	}
	t.Setenv("SQLITE_TMPDIR", t.TempDir())
	if err := aeadvfs.RekeyPages(context.Background(), db); err != nil {
		t.Fatal(err)
	}
	var store int
	if err := db.QueryRow(`PRAGMA temp_store`).Scan(&store); err != nil || store != 2 {
		t.Fatalf("temp_store not restored: %d %v", store, err)
	}
	if err := check(db, many); err != nil {
		t.Fatal(err)
	}
}
