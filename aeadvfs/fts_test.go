package aeadvfs_test

import (
	"bytes"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/ncruces/go-sqlite3"
	"github.com/ncruces/go-sqlite3/driver"
	"github.com/ncruces/go-sqlite3/ext/fts5"

	"github.com/leecorp-labs/PolyCipherLite/aeadvfs"
)

// ftsTerm is a word only the full-text index and its rows hold.
const ftsTerm = "zebracorn"

func ftsFill(t testing.TB, db *sql.DB, n int) {
	t.Helper()
	if _, err := db.Exec(`CREATE VIRTUAL TABLE notes USING fts5(body)`); err != nil {
		t.Fatal(err)
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for i := range n {
		body := fmt.Sprintf("note %d about the weather and the garden", i)
		if i%100 == 0 {
			body += " " + ftsTerm
		}
		if _, err := tx.Exec(`INSERT INTO notes (body) VALUES (?)`, body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// TestFTS5 checks that FTS5 runs on an encrypted file and that its index
// terms stay sealed on disk like any other page.
func TestFTS5(t *testing.T) {
	dir := t.TempDir()
	name, _ := newVFS(t)
	db, err := aeadvfs.Open(filepath.Join(dir, "fts.db"), name, func(c *sqlite3.Conn) error {
		if err := c.Exec(`PRAGMA journal_mode=WAL; PRAGMA temp_store=memory`); err != nil {
			return err
		}
		return fts5.Register(c)
	})
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	ftsFill(t, db, 1000)
	var hits int
	if err := db.QueryRow(`SELECT count(*) FROM notes WHERE notes MATCH ?`, ftsTerm).Scan(&hits); err != nil {
		t.Fatal(err)
	}
	if hits != 10 {
		t.Fatalf("got %d hits; want 10", hits)
	}
	exec(t, db, `PRAGMA wal_checkpoint(TRUNCATE)`)
	for _, f := range leaksOf(t, dir, ftsTerm, "fts5") {
		t.Errorf("plaintext on disk: %s", f)
	}
}

func leaksOf(t *testing.T, dir string, words ...string) []string {
	t.Helper()
	found := leaks(t, dir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range words {
			if bytes.Contains(raw, []byte(w)) {
				found = append(found, e.Name()+": "+w)
			}
		}
	}
	return found
}

func ftsBenchDB(b *testing.B, encrypted bool) *sql.DB {
	b.Helper()
	path := filepath.Join(b.TempDir(), "fts.db")
	init := func(c *sqlite3.Conn) error {
		if err := c.Exec(`PRAGMA journal_mode=WAL`); err != nil {
			return err
		}
		return fts5.Register(c)
	}
	var db *sql.DB
	var err error
	if encrypted {
		r := newKeyringWithKey(b)
		name := fmt.Sprintf("pcl-fts-%d", vfsSeq.Add(1))
		if err := aeadvfs.Register(name, r, purpose); err != nil {
			b.Fatal(err)
		}
		db, err = aeadvfs.Open(path, name, init)
	} else {
		db, err = driver.Open("file:"+path, init)
	}
	if err != nil {
		b.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	b.Cleanup(func() { _ = db.Close() })
	ftsFill(b, db, 20000)
	return db
}

func benchFTSMatch(b *testing.B, encrypted bool) {
	db := ftsBenchDB(b, encrypted)
	var n int
	for b.Loop() {
		if err := db.QueryRow(`SELECT count(*) FROM notes WHERE notes MATCH ?`, ftsTerm).Scan(&n); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkFTSMatchPlain(b *testing.B)     { benchFTSMatch(b, false) }
func BenchmarkFTSMatchEncrypted(b *testing.B) { benchFTSMatch(b, true) }

func benchFTSInsert(b *testing.B, encrypted bool) {
	db := ftsBenchDB(b, encrypted)
	for b.Loop() {
		if _, err := db.Exec(`INSERT INTO notes (body) VALUES ('one more note about the garden')`); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkFTSInsertPlain(b *testing.B)     { benchFTSInsert(b, false) }
func BenchmarkFTSInsertEncrypted(b *testing.B) { benchFTSInsert(b, true) }
