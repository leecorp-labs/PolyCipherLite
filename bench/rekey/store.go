package main

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/leecorp-labs/PolyCipherLite/aeadvfs"
	"github.com/leecorp-labs/PolyCipherLite/codec"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"github.com/leecorp-labs/PolyCipherLite/policy"
	"github.com/ncruces/go-sqlite3"
)

const filePurpose = "file:docs"

var (
	docs = policy.Policy{Tables: []policy.Table{{Name: "docs", RowKey: "id", Columns: []policy.Column{
		{Name: "name", Encrypted: true, Index: "name_idx"}, {Name: "body", Encrypted: true}, {Name: "ver"},
	}}}}
	columns = []string{codec.Purpose("docs", "name"), codec.Purpose("docs", "body")}
)

// Every value can be recomputed: the name from the id, the body from the id
// and the plaintext version, so a check needs no list of what was written.
func name(id int64) string { return fmt.Sprintf("name-%d", id) }

func body(id, ver int64) string {
	h := sha256.Sum256(fmt.Appendf(nil, "%d/%d", id, ver))
	return fmt.Sprintf("%d/%d %s", id, ver, hex.EncodeToString(bytes.Repeat(h[:], 3)))
}

// store is the open test database.
type store struct {
	dir  string
	vfs  string
	ring *keyring.Keyring
	sql  *sql.DB
	db   *policy.DB
}

var vfsSeq int

func openStore(dir string, ring *keyring.Keyring, file string) (*store, error) {
	return openStoreWith(dir, ring, file, "")
}

// openStoreWith opens the store with extra pragmas on every connection.
func openStoreWith(dir string, ring *keyring.Keyring, file, extra string) (*store, error) {
	vfsSeq++
	vfs := fmt.Sprintf("rekey-%d", vfsSeq)
	if err := aeadvfs.Register(vfs, ring, filePurpose); err != nil {
		return nil, err
	}
	pool, err := aeadvfs.Open(filepath.Join(dir, file), vfs, func(c *sqlite3.Conn) error {
		return c.Exec(`PRAGMA journal_mode=WAL; PRAGMA temp_store=memory; PRAGMA busy_timeout=5000` + extra) // as pclited
	})
	if err != nil {
		return nil, err
	}
	s := &store{dir: dir, vfs: vfs, ring: ring, sql: pool}
	if s.db, err = policy.New(pool, docs, ring); err == nil {
		err = s.db.CreateTables(ctx)
	}
	if err != nil {
		return nil, errors.Join(err, pool.Close())
	}
	return s, nil
}

func kekOf(dir string) (keyring.Wrapper, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "kek")) // #nosec G304 G703 -- test directory
	if err != nil {
		return nil, err
	}
	return keyring.NewKeyWrapper(raw)
}

func loadRing(dir string) (*keyring.Keyring, error) {
	w, err := kekOf(dir)
	if err != nil {
		return nil, err
	}
	sealed, err := os.ReadFile(filepath.Join(dir, "keyring")) // #nosec G304 G703 -- test directory
	if err != nil {
		return nil, err
	}
	return keyring.Open(sealed, w)
}

// rotate saves a keyring with new column keys, and only then lets the open
// store use them: a crash in between never leaves a value without its key.
func (s *store) rotate() error {
	next, err := s.ring.Share(append([]string{filePurpose}, columns...))
	if err != nil {
		return err
	}
	for _, p := range columns {
		if _, err := next.Rotate(p); err != nil {
			return err
		}
	}
	if err := saveRing(s.dir, next); err != nil {
		return err
	}
	return s.ring.Merge(next, columns)
}

func saveRing(dir string, r *keyring.Keyring) error {
	w, err := kekOf(dir)
	if err != nil {
		return err
	}
	sealed, err := r.Seal(w)
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, "keyring.new")
	f, err := os.Create(tmp) // #nosec G304 G703 -- test directory
	if err != nil {
		return err
	}
	_, err = f.Write(sealed)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, "keyring")) // #nosec G703 -- test directory
}

// pass re-encrypts the whole table in batches; each runs between them.
func (s *store) pass(batch int, each func(policy.Batch)) (total policy.Batch, err error) {
	for !total.Done {
		b, err := s.db.ReencryptBatch(ctx, "docs", total.Next, batch)
		if err != nil {
			return total, err
		}
		total.Values += b.Values
		total.Changed += b.Changed
		total.Unreadable += b.Unreadable
		total.Next, total.Done = b.Next, b.Done
		if each != nil {
			each(b)
		}
	}
	return total, nil
}

// verify reads every row, opens every value and compares it with what it
// must be, then checks blind indexes, SQLite structure and row count.
func (s *store) verify(rows int) error {
	rs, err := s.sql.Query(`SELECT id, name, body, ver FROM docs`)
	if err != nil {
		return err
	}
	defer func() { _ = rs.Close() }()
	n := 0
	for ; rs.Next(); n++ {
		var id, ver int64
		var nm, bd []byte
		if err := rs.Scan(&id, &nm, &bd, &ver); err != nil {
			return err
		}
		if err := s.verifyRow(id, ver, nm, bd); err != nil {
			return fmt.Errorf("row %d: %w", id, err)
		}
	}
	if err := rs.Err(); err != nil {
		return err
	}
	c, err := s.db.CheckTable(ctx, "docs")
	if err != nil {
		return err
	}
	if n != rows || c != (policy.Check{Values: 2 * rows}) {
		return fmt.Errorf("%d rows (want %d), check %+v", n, rows, c)
	}
	return s.integrity("integrity_check")
}

func (s *store) verifyRow(id, ver int64, nm, bd []byte) error {
	gotName, err1 := s.db.Open("docs", "name", id, nm)
	gotBody, err2 := s.db.Open("docs", "body", id, bd)
	if err := errors.Join(err1, err2); err != nil {
		return err
	}
	if gotName != name(id) || gotBody != body(id, ver) {
		return errors.New("wrong content")
	}
	return nil
}

func (s *store) integrity(pragma string) error {
	var out string
	if err := s.sql.QueryRow(`PRAGMA ` + pragma).Scan(&out); err != nil || out != "ok" {
		return fmt.Errorf("%s: %s %w", pragma, out, err)
	}
	return nil
}

func (s *store) expectPending(want int) error {
	n, err := s.db.PendingValues(ctx, "docs")
	if err == nil && n != want {
		err = fmt.Errorf("%d values under old keys, want %d", n, want)
	}
	return err
}
