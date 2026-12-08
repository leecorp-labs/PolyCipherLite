package aeadvfs_test

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/aeadvfs"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"github.com/ncruces/go-sqlite3"
)

// Same workloads as internal/filespike, to compare with adiantum and xts.

func benchDB(b *testing.B) *sql.DB {
	b.Helper()
	r := keyring.New()
	if _, err := r.Rotate(purpose); err != nil {
		b.Fatal(err)
	}
	name := fmt.Sprintf("pcl-bench-%d", vfsSeq.Add(1))
	if err := aeadvfs.Register(name, r, purpose); err != nil {
		b.Fatal(err)
	}
	db, err := aeadvfs.Open(filepath.Join(b.TempDir(), "b.db"), name, func(c *sqlite3.Conn) error {
		return c.Exec(`PRAGMA journal_mode=WAL`)
	})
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

func BenchmarkInsert(b *testing.B) {
	db := benchDB(b)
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

func BenchmarkPointSelect(b *testing.B) {
	db := benchDB(b)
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
