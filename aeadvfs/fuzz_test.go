package aeadvfs_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/aeadvfs"
)

// FuzzAnchorText: any text either fails to parse or round-trips.
func FuzzAnchorText(f *testing.F) {
	f.Add([]byte("pcl-anchor/1:3:00"))
	f.Add([]byte("pcl-anchor/1:007:" + "ab"))
	f.Fuzz(func(t *testing.T, text []byte) {
		var a aeadvfs.Anchor
		if a.UnmarshalText(text) != nil {
			return
		}
		out, err := a.MarshalText()
		if err != nil {
			t.Fatal(err)
		}
		var b aeadvfs.Anchor
		if err := b.UnmarshalText(out); err != nil || b != a {
			t.Fatalf("round trip of %q failed: %v", text, err)
		}
	})
}

// FuzzOpenFile: a database file with arbitrary content never panics the
// VFS; it is either refused or read without error.
func FuzzOpenFile(f *testing.F) {
	name := fuzzVFS(f)
	dir := f.TempDir()
	valid := filepath.Join(dir, "valid.db")
	db, err := aeadvfs.Open(valid, name, nil)
	if err != nil {
		f.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE t (v TEXT); INSERT INTO t VALUES ('x')`); err != nil {
		f.Fatal(err)
	}
	_ = db.Close()
	seed, _ := os.ReadFile(valid)
	f.Add(seed)
	f.Add(seed[:4096])
	f.Add([]byte("SQLite format 3\x00"))
	f.Fuzz(func(t *testing.T, data []byte) {
		path := filepath.Join(t.TempDir(), "f.db")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		db, err := openErr(path, name)
		if err != nil {
			return
		}
		defer func() { _ = db.Close() }()
		var n int
		_ = db.QueryRow(`SELECT count(*) FROM sqlite_schema`).Scan(&n)
	})
}

func fuzzVFS(f *testing.F) string {
	f.Helper()
	r := newKeyringWithKey(f)
	name := "pcl-fuzz"
	if err := aeadvfs.Register(name, r, purpose); err != nil {
		f.Fatal(err)
	}
	return name
}
