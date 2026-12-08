package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"path/filepath"

	"github.com/leecorp-labs/PolyCipherLite/aeadvfs"
	"github.com/leecorp-labs/PolyCipherLite/codec"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"github.com/ncruces/go-sqlite3"
	"github.com/ncruces/go-sqlite3/driver"
	_ "github.com/ncruces/go-sqlite3/vfs/adiantum" // registers the stock "adiantum" VFS
)

const pragmas = `PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=10000; PRAGMA temp_store=memory`

// store is one variant opened: the pool and the operations on table t.
type store interface {
	get(ctx context.Context, id int64) error
	scan(ctx context.Context, from int64, n int) error
	insertBatch(ctx context.Context, ids []int64) error // one transaction
}

type variant struct {
	name string
	open func(dir string) (store, error)
}

func variants() []variant {
	return []variant{
		{"sqlite (ncruces, no encryption)", func(dir string) (store, error) {
			return openPlain("file:" + filepath.Join(dir, "plain.db"))
		}},
		{"ncruces adiantum VFS (1 layer)", func(dir string) (store, error) {
			key := make([]byte, 32)
			_, _ = rand.Read(key)
			u := "file:" + filepath.Join(dir, "adiantum.db") + "?vfs=adiantum&hexkey=" + hex.EncodeToString(key)
			return openPlain(u)
		}},
		{"aeadvfs (AEAD + Adiantum)", func(dir string) (store, error) { return openAEAD(dir, "aead.db") }},
		{"aeadvfs + sealed columns (codec)", func(dir string) (store, error) { return openSealed(dir) }},
	}
}

// plainStore runs plain SQL on table t (id, a, b, c).
type plainStore struct{ pool *sql.DB }

func openPlain(uri string) (store, error) {
	pool, err := driver.Open(uri, func(c *sqlite3.Conn) error { return c.Exec(pragmas) })
	if err != nil {
		return nil, err
	}
	_, err = pool.Exec(`CREATE TABLE IF NOT EXISTS t (id INTEGER PRIMARY KEY, a TEXT, b TEXT, c INTEGER)`)
	return &plainStore{pool}, err
}

func (s *plainStore) get(ctx context.Context, id int64) error {
	var a, b string
	var c int64
	return s.pool.QueryRowContext(ctx, `SELECT a, b, c FROM t WHERE id = ?`, id).Scan(&a, &b, &c)
}

func (s *plainStore) scan(ctx context.Context, from int64, n int) error {
	rows, err := s.pool.QueryContext(ctx, `SELECT id, a, b, c FROM t WHERE id >= ? ORDER BY id LIMIT ?`, from, n)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id, c int64
		var a, b string
		if err := rows.Scan(&id, &a, &b, &c); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (s *plainStore) insertBatch(ctx context.Context, ids []int64) error {
	return inTx(ctx, s.pool, func(tx *sql.Tx) error {
		for _, id := range ids {
			if _, err := tx.ExecContext(ctx, `INSERT INTO t (id, a, b, c) VALUES (?, ?, ?, ?)`, id, text(id, "a"), text(id, "b"), id); err != nil {
				return err
			}
		}
		return nil
	})
}

func inTx(ctx context.Context, pool *sql.DB, fn func(*sql.Tx) error) error {
	tx, err := pool.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

func text(id int64, col string) string {
	return fmt.Sprintf("%s-%08d-%s", col, id, "payload-of-about-sixty-bytes-for-each-value-0123456789")
}

func ring() (*keyring.Keyring, error) {
	r := keyring.New()
	for _, p := range []string{"file:load", codec.Purpose("t", "a"), codec.Purpose("t", "b")} {
		if _, err := r.Rotate(p); err != nil {
			return nil, err
		}
	}
	return r, nil
}

var vfsSeq int

func openAEAD(dir, file string) (store, error) {
	r, err := ring()
	if err != nil {
		return nil, err
	}
	return openAEADWith(r, dir, file)
}

func openAEADWith(r *keyring.Keyring, dir, file string) (*plainStore, error) {
	vfsSeq++
	name := fmt.Sprintf("load-%d", vfsSeq)
	if err := aeadvfs.Register(name, r, "file:load"); err != nil {
		return nil, err
	}
	pool, err := aeadvfs.Open(filepath.Join(dir, file), name, func(c *sqlite3.Conn) error { return c.Exec(pragmas) })
	if err != nil {
		return nil, err
	}
	_, err = pool.Exec(`CREATE TABLE IF NOT EXISTS t (id INTEGER PRIMARY KEY, a TEXT, b TEXT, c INTEGER)`)
	return &plainStore{pool}, err
}
