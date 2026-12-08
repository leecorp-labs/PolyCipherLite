package aeadvfs_test

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/aeadvfs"
	"github.com/ncruces/go-sqlite3"
)

func anchor(t *testing.T, db *sql.DB) aeadvfs.Anchor {
	t.Helper()
	a, err := aeadvfs.ComputeAnchor(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func verify(db *sql.DB, a aeadvfs.Anchor) error {
	return aeadvfs.VerifyAnchor(context.Background(), db, a)
}

func TestAnchorIsStableWithoutWrites(t *testing.T) {
	for _, mode := range journalModes {
		t.Run(mode, func(t *testing.T) {
			name, _ := newVFS(t)
			path := filepath.Join(t.TempDir(), "t.db")
			db := open(t, path, name, mode)
			fill(t, db, 0, rows) // in WAL mode the rows are still in the WAL
			a := anchor(t, db)
			if err := check(db, rows); err != nil {
				t.Fatal(err)
			}
			if err := verify(db, a); err != nil {
				t.Fatalf("reads changed the anchor: %v", err)
			}
			_ = db.Close()
			if err := verify(open(t, path, name, mode), a); err != nil {
				t.Fatalf("after reopen: %v", err)
			}
		})
	}
}

func TestAnchorDetectsChange(t *testing.T) {
	name, _ := newVFS(t)
	db := open(t, filepath.Join(t.TempDir(), "t.db"), name, "WAL")
	fill(t, db, 0, rows)
	a := anchor(t, db)
	exec(t, db, `UPDATE t SET v = 'changed' WHERE id = 7`)
	if err := verify(db, a); !errors.Is(err, aeadvfs.ErrAnchorMismatch) {
		t.Fatalf("change not detected: %v", err)
	}
	if err := verify(db, anchor(t, db)); err != nil {
		t.Fatalf("a recomputed anchor must match: %v", err)
	}
}

// TestAnchorDetectsWholeFileRollback: an older copy of the file is accepted
// by the VFS (valid pages) but not by the anchor taken after the change.
func TestAnchorDetectsWholeFileRollback(t *testing.T) {
	name, _ := newVFS(t)
	path := filepath.Join(t.TempDir(), "t.db")
	db := open(t, path, name, "DELETE")
	fill(t, db, 0, rows)
	_ = db.Close()
	old, _ := os.ReadFile(path)

	db = open(t, path, name, "DELETE")
	exec(t, db, `DELETE FROM t WHERE id >= 100`)
	latest := anchor(t, db)
	_ = db.Close()

	if err := os.WriteFile(path, old, 0o600); err != nil {
		t.Fatal(err)
	}
	db = open(t, path, name, "DELETE")
	if err := check(db, rows); err != nil {
		t.Fatalf("the old file should still be readable: %v", err)
	}
	if err := verify(db, latest); !errors.Is(err, aeadvfs.ErrAnchorMismatch) {
		t.Fatalf("whole-file rollback not detected: %v", err)
	}
}

// TestAnchorDetectsSinglePageRollback: one page replaced by an older valid
// version of itself (the gap documented by TestOldPageVersionIsAccepted).
func TestAnchorDetectsSinglePageRollback(t *testing.T) {
	name, _ := newVFS(t)
	path := filepath.Join(t.TempDir(), "t.db")
	db := open(t, path, name, "DELETE")
	fill(t, db, 0, rows)
	_ = db.Close()
	old, _ := os.ReadFile(path)

	db = open(t, path, name, "DELETE")
	exec(t, db, `UPDATE t SET v = 'new' WHERE id = 0`)
	latest := anchor(t, db)
	_ = db.Close()
	now, _ := os.ReadFile(path)

	// Restore only the pages that differ, one at a time, keeping the rest.
	restored := 0
	for off := 0; off+4096 <= len(now) && off+4096 <= len(old); off += 4096 {
		if string(now[off:off+4096]) == string(old[off:off+4096]) {
			continue
		}
		mixed := append([]byte(nil), now...)
		copy(mixed[off:off+4096], old[off:off+4096])
		if err := os.WriteFile(path, mixed, 0o600); err != nil {
			t.Fatal(err)
		}
		db := open(t, path, name, "DELETE")
		if err := verify(db, latest); !errors.Is(err, aeadvfs.ErrAnchorMismatch) {
			t.Fatalf("page at %d rolled back without detection: %v", off, err)
		}
		_ = db.Close()
		restored++
	}
	if restored == 0 {
		t.Fatal("the update changed no page")
	}
}

func TestAnchorText(t *testing.T) {
	name, _ := newVFS(t)
	a := anchor(t, open(t, filepath.Join(t.TempDir(), "t.db"), name, "WAL"))
	text, err := a.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	var b aeadvfs.Anchor
	if err := b.UnmarshalText(text); err != nil || b != a {
		t.Fatalf("round trip failed: %v", err)
	}
	for _, bad := range []string{"", "pcl-anchor/1:x:00", "pcl-anchor/9:1:00", "pcl-anchor/1:1:zz", "pcl-anchor/1:1:00"} {
		if err := b.UnmarshalText([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// TestAnchorWithConcurrentWriter: while another connection writes, the
// anchor is either computed or refused with ErrAnchorBusy; once writes stop,
// a computed anchor verifies.
func TestAnchorWithConcurrentWriter(t *testing.T) {
	name, _ := newVFS(t)
	db, err := aeadvfs.Open(filepath.Join(t.TempDir(), "t.db"), name, func(c *sqlite3.Conn) error {
		return c.Exec(`PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000`)
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(3)
	fill(t, db, 0, 10)

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 10; i < 300; i++ {
			if _, err := db.Exec(`INSERT INTO t (id, v) VALUES (?, ?)`, i, value(i)); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	for range 10 {
		if _, err := aeadvfs.ComputeAnchor(context.Background(), db); err != nil && !errors.Is(err, aeadvfs.ErrAnchorBusy) {
			t.Fatalf("unexpected error under concurrent writes: %v", err)
		}
	}
	<-done
	if err := verify(db, anchor(t, db)); err != nil {
		t.Fatal(err)
	}
	if err := check(db, 300); err != nil {
		t.Fatal(err)
	}
}
