package aeadvfs_test

import (
	"bytes"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/aeadvfs"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"github.com/ncruces/go-sqlite3"
)

const (
	purpose = "file:test"
	rows    = 300
	marker  = "PCL-SECRET-"
)

var vfsSeq atomic.Int64

// newVFS registers a fresh VFS with its own keyring and returns both.
func newVFS(t *testing.T) (string, *keyring.Keyring) {
	t.Helper()
	r := newKeyringWithKey(t)
	return register(t, r), r
}

// newKeyringWithKey returns a keyring with one key for purpose.
func newKeyringWithKey(t testing.TB) *keyring.Keyring {
	t.Helper()
	r := keyring.New()
	if _, err := r.Rotate(purpose); err != nil {
		t.Fatal(err)
	}
	return r
}

func register(t *testing.T, r *keyring.Keyring) string {
	t.Helper()
	name := fmt.Sprintf("pcl-test-%d", vfsSeq.Add(1))
	if err := aeadvfs.Register(name, r, purpose); err != nil {
		t.Fatal(err)
	}
	return name
}

// open opens path through vfsName with the given journal mode.
func open(t *testing.T, path, vfsName, journal string) *sql.DB {
	t.Helper()
	db, err := aeadvfs.Open(path, vfsName, func(c *sqlite3.Conn) error {
		return c.Exec("PRAGMA journal_mode=" + journal + "; PRAGMA temp_store=memory; PRAGMA wal_autocheckpoint=0")
	})
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func exec(t *testing.T, db interface {
	Exec(string, ...any) (sql.Result, error)
}, q string, args ...any) {
	t.Helper()
	if _, err := db.Exec(q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func value(i int) string { return fmt.Sprintf("%s%04d-%s", marker, i, strings.Repeat("v", 300)) }

// fill creates table t with rows [from, to) in one transaction.
func fill(t *testing.T, db *sql.DB, from, to int) {
	t.Helper()
	exec(t, db, `CREATE TABLE IF NOT EXISTS t (id INTEGER PRIMARY KEY, v TEXT)`)
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for i := from; i < to; i++ {
		exec(t, tx, `INSERT INTO t (id, v) VALUES (?, ?)`, i, value(i))
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// check returns an error unless table t holds exactly rows [0, n) intact.
func check(db *sql.DB, n int) error {
	rs, err := db.Query(`SELECT id, v FROM t ORDER BY id`)
	if err != nil {
		return err
	}
	defer func() { _ = rs.Close() }()
	i := 0
	for rs.Next() {
		var id int
		var v string
		if err := rs.Scan(&id, &v); err != nil {
			return err
		}
		if id != i || v != value(i) {
			return fmt.Errorf("row %d altered", i)
		}
		i++
	}
	if err := rs.Err(); err != nil {
		return err
	}
	if i != n {
		return fmt.Errorf("got %d rows; want %d", i, n)
	}
	return nil
}

// leaks lists files of dir containing plaintext markers.
func leaks(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, e := range entries {
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range []string{marker, "CREATE TABLE"} {
			if bytes.Contains(raw, []byte(m)) {
				found = append(found, e.Name()+": "+m)
			}
		}
	}
	return found
}

// snapshot copies the files of src matching prefix into a new directory,
// simulating the disk state at a crash.
func snapshot(t *testing.T, src, prefix string) string {
	t.Helper()
	dst := t.TempDir()
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), prefix) || strings.HasSuffix(e.Name(), "-shm") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dst, e.Name()), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dst
}

func flipByte(t *testing.T, path string, off int64) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if off < 0 {
		off += int64(len(raw))
	}
	raw[off] ^= 0x01
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}
