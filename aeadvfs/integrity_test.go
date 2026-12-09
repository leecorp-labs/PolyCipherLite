package aeadvfs_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ncruces/go-sqlite3"
)

// TestEveryPageIsAuthenticated flips one byte in each page of the database
// in turn. Reading must either return intact data (the page was not needed)
// or fail with IOERR_DATA; altered data must never come back. The stock xts
// VFS fails this (internal/filespike).
func TestEveryPageIsAuthenticated(t *testing.T) {
	name, _ := newVFS(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "t.db")
	db := open(t, path, name, "DELETE")
	fill(t, db, 0, rows)
	_ = db.Close()

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	pages := info.Size() / 4096
	detected := 0
	for page := int64(0); page < pages; page++ {
		copyDir := snapshot(t, dir, "t.db")
		flipByte(t, filepath.Join(copyDir, "t.db"), page*4096+1234)
		db, err := openErr(filepath.Join(copyDir, "t.db"), name)
		if err == nil {
			err = check(db, rows)
			_ = db.Close()
		}
		switch {
		case err == nil:
		case errors.Is(err, sqlite3.IOERR_DATA):
			detected++
		default:
			t.Fatalf("page %d: altered page not reported as IOERR_DATA: %v", page, err)
		}
	}
	if detected == 0 {
		t.Fatal("no tampering detected at all")
	}
	t.Logf("%d of %d tampered pages detected (others are not read by the query)", detected, pages)
}

// TestOldPageVersionIsAccepted documents the open gap of ARCHITECTURE D8: a page
// replaced by an older valid version of itself (same offset) is accepted.
func TestOldPageVersionIsAccepted(t *testing.T) {
	name, _ := newVFS(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "t.db")
	db := open(t, path, name, "DELETE")
	fill(t, db, 0, rows)
	_ = db.Close()
	old, _ := os.ReadFile(path)

	db = open(t, path, name, "DELETE")
	exec(t, db, `UPDATE t SET v = 'new' WHERE id = 0`)
	_ = db.Close()
	if err := os.WriteFile(path, old, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := check(open(t, path, name, "DELETE"), rows); err != nil {
		t.Fatalf("expected the old version to be accepted silently: %v", err)
	}
}

func TestWrongKeyringIsRejected(t *testing.T) {
	name, _ := newVFS(t)
	path := filepath.Join(t.TempDir(), "t.db")
	db := open(t, path, name, "WAL")
	fill(t, db, 0, 10)
	_ = db.Close()

	other, _ := newVFS(t)
	if _, err := openErr(path, other); !errors.Is(err, sqlite3.IOERR_DATA) {
		t.Fatalf("other keyring: %v; want IOERR_DATA", err)
	}
}

func TestPlainDatabaseIsRejected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "plain.db")
	plain, err := sqlOpenPlain(path)
	if err != nil {
		t.Fatal(err)
	}
	exec(t, plain, `CREATE TABLE t (v TEXT)`)
	_ = plain.Close()

	name, _ := newVFS(t)
	if _, err := openErr(path, name); err == nil {
		t.Fatal("a plain SQLite file was opened through the encrypting VFS")
	}
}

func TestKeyParametersAndPragmasAreRefused(t *testing.T) {
	name, _ := newVFS(t)
	path := filepath.Join(t.TempDir(), "t.db")
	db := open(t, path, name, "DELETE")
	if _, err := db.Exec(`PRAGMA hexkey='` + string(make([]byte, 0)) + `00'`); err == nil {
		t.Error("PRAGMA hexkey was accepted")
	}
	exec(t, db, `PRAGMA page_size=8192`)
	exec(t, db, `VACUUM`)
	var size int
	if err := db.QueryRow(`PRAGMA page_size`).Scan(&size); err != nil || size != 4096 {
		t.Errorf("page size changed to %d (%v)", size, err)
	}
	if _, err := sqlOpenDSN("file:" + path + "?vfs=" + name + "&hexkey=00"); err == nil {
		t.Error("a key in the URI was accepted")
	}
}
