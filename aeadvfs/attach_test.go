package aeadvfs_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/aeadvfs"
	"github.com/ncruces/go-sqlite3"
)

const salPurpose = "file:sal"

// twoFiles registers the VFS of main.db (purpose) and of sal.db
// (salPurpose), both from one keyring, and opens main.db with sal.db
// attached as "sal" on every connection.
func twoFiles(t *testing.T) (db *sql.DB, dir, mainVFS, salVFS string) {
	t.Helper()
	mainVFS, r := newVFS(t)
	if _, err := r.Rotate(salPurpose); err != nil {
		t.Fatal(err)
	}
	salVFS = fmt.Sprintf("pcl-test-sal-%d", vfsSeq.Add(1))
	if err := aeadvfs.Register(salVFS, r, salPurpose); err != nil {
		t.Fatal(err)
	}
	dir = t.TempDir()
	db, err := aeadvfs.Open(filepath.Join(dir, "main.db"), mainVFS, func(c *sqlite3.Conn) error {
		return aeadvfs.Attach(c, "sal", filepath.Join(dir, "sal.db"), salVFS)
	})
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(2) // the attachment must exist on every connection
	t.Cleanup(func() { _ = db.Close() })
	return db, dir, mainVFS, salVFS
}

// TestAttachJoinsTwoFiles (ARCHITECTURE D31): a join across two files, each
// sealed with its own key; each file opens alone with its own VFS and is
// anchored and backed up on its own; neither holds plaintext.
func TestAttachJoinsTwoFiles(t *testing.T) {
	db, dir, mainVFS, salVFS := twoFiles(t)
	exec(t, db, `CREATE TABLE people (id INTEGER PRIMARY KEY, name TEXT)`)
	exec(t, db, `CREATE TABLE sal.salaries (person INTEGER, amount TEXT)`)
	exec(t, db, `INSERT INTO people VALUES (1, ?)`, marker+"ana")
	exec(t, db, `INSERT INTO sal.salaries VALUES (1, ?)`, marker+"5000")
	var name, amount string
	if err := db.QueryRow(`SELECT p.name, s.amount FROM people p JOIN sal.salaries s ON s.person = p.id`).Scan(&name, &amount); err != nil || amount != marker+"5000" {
		t.Fatalf("join: %q %q %v", name, amount, err)
	}
	_ = db.Close()
	if found := leaks(t, dir); len(found) > 0 {
		t.Fatalf("plaintext on disk: %v", found)
	}

	sal := open(t, filepath.Join(dir, "sal.db"), salVFS, "DELETE")
	ctx := context.Background()
	a, err := aeadvfs.ComputeAnchor(ctx, sal)
	if err != nil {
		t.Fatal(err)
	}
	bak := filepath.Join(t.TempDir(), "sal.bak")
	b, err := aeadvfs.Backup(ctx, sal, bak, aeadvfs.BackupOptions{VFS: salVFS})
	if err != nil || b.Pages != a.Pages {
		t.Fatalf("backup of the attached file: %v (%d pages, backup %d)", err, a.Pages, b.Pages)
	}
	if _, err := aeadvfs.Restore(ctx, sal, bak, b, aeadvfs.BackupOptions{VFS: salVFS}); err != nil {
		t.Fatalf("restore of the attached file: %v", err)
	}
	wrong := open(t, filepath.Join(dir, "sal.db"), mainVFS, "DELETE")
	if err := wrong.QueryRow(`SELECT count(*) FROM salaries`).Scan(new(int)); err == nil {
		t.Fatal("sal.db read with the key of main.db")
	}
}

// TestAttachRefusals: bad schema names, and a keyring without the file
// purpose cannot attach it.
func TestAttachRefusals(t *testing.T) {
	name, _ := newVFS(t)
	dir := t.TempDir()
	for _, schema := range []string{"main", "temp", "Sal", "x; DROP"} {
		db, _ := aeadvfs.Open(filepath.Join(dir, "m.db"), name, func(c *sqlite3.Conn) error {
			return aeadvfs.Attach(c, schema, filepath.Join(dir, "s.db"), name)
		})
		if err := db.Ping(); !errors.Is(err, aeadvfs.ErrSchema) {
			t.Errorf("schema %q: %v", schema, err)
		}
		_ = db.Close()
	}
	_, other := newVFS(t) // a keyring without file:sal
	if err := aeadvfs.Register("pcl-test-nosal", other, salPurpose); err == nil {
		t.Error("registered a purpose the keyring does not hold")
	}
}
