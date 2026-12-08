package aeadvfs_test

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/aeadvfs"
	"github.com/ncruces/go-sqlite3"
	"github.com/ncruces/go-sqlite3/driver"
)

func openErr(path, vfsName string) (*sql.DB, error) {
	db, err := aeadvfs.Open(path, vfsName, nil)
	if err != nil {
		return nil, err
	}
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

func sqlOpenPlain(path string) (*sql.DB, error) { return driver.Open("file:" + path) }

func sqlOpenDSN(dsn string) (*sql.DB, error) {
	db, err := driver.Open(dsn)
	if err != nil {
		return nil, err
	}
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

// TestTornWALFrameIsDiscarded simulates a crash while the last transaction
// was being appended: its final frames are damaged. The database must open,
// keep the committed transaction before it and drop the damaged one.
func TestTornWALFrameIsDiscarded(t *testing.T) {
	for name, damage := range map[string]func(t *testing.T, wal string){
		"flipped tail": func(t *testing.T, wal string) { flipByte(t, wal, -100) },
		"cut mid-frame": func(t *testing.T, wal string) {
			info, _ := os.Stat(wal)
			if err := os.Truncate(wal, info.Size()-2000); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			vfsName, _ := newVFS(t)
			dir := t.TempDir()
			db := open(t, filepath.Join(dir, "t.db"), vfsName, "WAL")
			fill(t, db, 0, 50)                // committed, must survive
			fill(t, db, 50, rows)             // last transaction, many frames
			crash := snapshot(t, dir, "t.db") // WAL kept: autocheckpoint off
			damage(t, filepath.Join(crash, "t.db-wal"))

			got, err := openErr(filepath.Join(crash, "t.db"), vfsName)
			if err != nil {
				t.Fatalf("database does not open after a torn WAL: %v", err)
			}
			defer func() { _ = got.Close() }()
			if err := check(got, 50); err != nil {
				t.Fatalf("expected only the first transaction: %v", err)
			}
		})
	}
}

// TestHotJournalRollback simulates a crash in the middle of a transaction in
// rollback-journal mode, after SQLite spilled modified pages to the database.
// Opening must roll back from the encrypted journal.
func TestHotJournalRollback(t *testing.T) {
	vfsName, _ := newVFS(t)
	dir := t.TempDir()
	db := open(t, filepath.Join(dir, "t.db"), vfsName, "DELETE")
	fill(t, db, 0, rows)
	exec(t, db, `PRAGMA cache_size=2`) // force spills to the database file
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	exec(t, tx, `UPDATE t SET v = 'changed'`)
	crash := snapshot(t, dir, "t.db")
	_ = tx.Rollback()
	if _, err := os.Stat(filepath.Join(crash, "t.db-journal")); err != nil {
		t.Fatalf("no hot journal in the crash image: %v", err)
	}

	got, err := openErr(filepath.Join(crash, "t.db"), vfsName)
	if err != nil {
		t.Fatalf("database does not open with a hot journal: %v", err)
	}
	defer func() { _ = got.Close() }()
	if err := check(got, rows); err != nil {
		t.Fatalf("rollback did not restore the original rows: %v", err)
	}
}

// TestBackupStaysEncrypted copies a database with the online backup API into
// a target opened through the same VFS.
func TestBackupStaysEncrypted(t *testing.T) {
	vfsName, _ := newVFS(t)
	db := open(t, filepath.Join(t.TempDir(), "t.db"), vfsName, "WAL")
	fill(t, db, 0, rows)

	dir := t.TempDir()
	dst := filepath.Join(dir, "backup.db")
	conn, err := db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	err = conn.Raw(func(dc any) error {
		return dc.(driver.Conn).Raw().Backup("main", "file:"+dst+"?vfs="+vfsName)
	})
	_ = conn.Close()
	if err != nil {
		t.Fatal(err)
	}
	if found := leaks(t, dir); len(found) > 0 {
		t.Fatalf("plaintext in backup: %v", found)
	}
	if err := check(open(t, dst, vfsName, "DELETE"), rows); err != nil {
		t.Fatal(err)
	}
}

// TestConcurrentConnections runs one writer and several readers on separate
// connections in WAL mode.
func TestConcurrentConnections(t *testing.T) {
	vfsName, _ := newVFS(t)
	path := filepath.Join(t.TempDir(), "t.db")
	db, err := aeadvfs.Open(path, vfsName, func(c *sqlite3.Conn) error {
		return c.Exec(`PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000`)
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(4)
	fill(t, db, 0, 10)

	var wg sync.WaitGroup
	wg.Go(func() {
		for i := 10; i < 200; i++ {
			if _, err := db.Exec(`INSERT INTO t (id, v) VALUES (?, ?)`, i, value(i)); err != nil {
				t.Error(err)
				return
			}
		}
	})
	for range 3 {
		wg.Go(func() {
			for range 200 {
				var n int
				if err := db.QueryRow(`SELECT count(*) FROM t`).Scan(&n); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
	if err := check(db, 200); err != nil {
		t.Fatal(err)
	}
}
