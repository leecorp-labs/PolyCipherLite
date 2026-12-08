// Package sqlcipher is a benchmark-only module (CGO) that measures SQLCipher
// through github.com/mutecomm/go-sqlcipher, to compare with the pure-Go VFSs
// of internal/filespike. It is not part of the library and is never shipped.
package sqlcipher_test

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"testing"

	_ "github.com/mutecomm/go-sqlcipher/v4" // registers the "sqlite3" driver
)

func openCipher(b *testing.B) *sql.DB {
	b.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		b.Fatal(err)
	}
	dsn := filepath.Join(b.TempDir(), "b.db") +
		"?_pragma_key=x'" + hex.EncodeToString(k) + "'&_pragma_cipher_page_size=4096&_journal_mode=WAL"
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		b.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	b.Cleanup(func() { _ = db.Close() })
	if _, err := db.Exec(`CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)`); err != nil {
		b.Fatal(err)
	}
	return db
}

// BenchmarkInsert mirrors filespike.BenchmarkInsert.
func BenchmarkInsert(b *testing.B) {
	db := openCipher(b)
	payload := fmt.Sprintf("%0200d", 0)
	for b.Loop() {
		tx, err := db.Begin()
		if err != nil {
			b.Fatal(err)
		}
		for range 100 {
			if _, err := tx.Exec(`INSERT INTO t (v) VALUES (?)`, payload); err != nil {
				b.Fatal(err)
			}
		}
		if err := tx.Commit(); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkPointSelect mirrors filespike.BenchmarkPointSelect.
func BenchmarkPointSelect(b *testing.B) {
	db := openCipher(b)
	if _, err := db.Exec(`WITH RECURSIVE s(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM s WHERE i < 10000)
		INSERT INTO t (id, v) SELECT i, printf('%0200d', i) FROM s`); err != nil {
		b.Fatal(err)
	}
	var v string
	i := 0
	for b.Loop() {
		i = i%10000 + 1
		if err := db.QueryRow(`SELECT v FROM t WHERE id = ?`, i).Scan(&v); err != nil {
			b.Fatal(err)
		}
	}
}
