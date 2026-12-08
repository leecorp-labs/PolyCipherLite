package filespike_test

import (
	"fmt"
	"path/filepath"
	"testing"
)

// benchModes compares the default (unencrypted) VFS with the encrypting ones.
var benchModes = []string{"", "adiantum", "xts"}

func benchName(vfsName string) string {
	if vfsName == "" {
		return "plain"
	}
	return vfsName
}

// BenchmarkInsert measures a transaction of 100 inserts in WAL mode.
func BenchmarkInsert(b *testing.B) {
	for _, vfsName := range benchModes {
		b.Run(benchName(vfsName), func(b *testing.B) {
			key := ""
			if vfsName != "" {
				key = newKey(b)
			}
			db := openDB(b, filepath.Join(b.TempDir(), "b.db"), vfsName, key, "WAL")
			mustExec(b, db, `CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)`)
			payload := fmt.Sprintf("%0200d", 0)
			for b.Loop() {
				tx, err := db.Begin()
				if err != nil {
					b.Fatal(err)
				}
				for range 100 {
					mustExec(b, tx, `INSERT INTO t (v) VALUES (?)`, payload)
				}
				if err := tx.Commit(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkPointSelect measures a primary-key lookup on 10k rows.
func BenchmarkPointSelect(b *testing.B) {
	for _, vfsName := range benchModes {
		b.Run(benchName(vfsName), func(b *testing.B) {
			key := ""
			if vfsName != "" {
				key = newKey(b)
			}
			db := openDB(b, filepath.Join(b.TempDir(), "b.db"), vfsName, key, "WAL")
			mustExec(b, db, `CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)`)
			mustExec(b, db, `WITH RECURSIVE s(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM s WHERE i < 10000)
				INSERT INTO t (id, v) SELECT i, printf('%0200d', i) FROM s`)
			var v string
			i := 0
			for b.Loop() {
				i = i%10000 + 1
				if err := db.QueryRow(`SELECT v FROM t WHERE id = ?`, i).Scan(&v); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
