package aeadvfs_test

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"sync"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/aeadvfs"
	"github.com/ncruces/go-sqlite3"
)

// anchorStore keeps the two anchors the way an application would.
type anchorStore struct {
	mu         sync.Mutex
	prev, next aeadvfs.ContinuousAnchor
	calls      int
	fail       error
}

func (s *anchorStore) store(prev, next aeadvfs.ContinuousAnchor) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail != nil {
		return s.fail
	}
	s.prev, s.next = prev, next
	s.calls++
	return nil
}

func (s *anchorStore) kept() []aeadvfs.ContinuousAnchor {
	s.mu.Lock()
	defer s.mu.Unlock()
	return []aeadvfs.ContinuousAnchor{s.prev, s.next}
}

// openFull opens a WAL database with synchronous=FULL, as the continuous
// anchor requires.
func openFull(t *testing.T, path, name string) *sql.DB {
	t.Helper()
	db, err := aeadvfs.Open(path, name, func(c *sqlite3.Conn) error {
		return c.Exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA wal_autocheckpoint=0")
	})
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func startContinuous(t *testing.T, path, name string, s *anchorStore, want ...aeadvfs.ContinuousAnchor) (*aeadvfs.Continuous, error) {
	t.Helper()
	db := openFull(t, path, name)
	c, err := aeadvfs.StartContinuous(context.Background(), db, s.store, want...)
	if c != nil {
		t.Cleanup(c.Stop)
	}
	return c, err
}

// TestContinuousFollowsEveryCommit: the anchor kept commit by commit
// (inserts, updates, deletes, a transaction larger than the page cache,
// checkpoints, VACUUM) equals the anchor computed from scratch.
func TestContinuousFollowsEveryCommit(t *testing.T) {
	name, _ := newVFS(t)
	path := filepath.Join(t.TempDir(), "c.db")
	db := openFull(t, path, name)
	fill(t, db, 0, 50)
	s := &anchorStore{}
	c, err := aeadvfs.StartContinuous(context.Background(), db, s.store)
	if err != nil {
		t.Fatal(err)
	}
	exec(t, db, `PRAGMA cache_size=5`) // forces frames of one transaction to spill
	fill(t, db, 50, 400)
	exec(t, db, `UPDATE t SET v = v WHERE id % 7 = 0`)
	exec(t, db, `PRAGMA wal_checkpoint(TRUNCATE)`)
	exec(t, db, `DELETE FROM t WHERE id >= 200`)
	exec(t, db, `VACUUM`)
	exec(t, db, `PRAGMA wal_checkpoint(RESTART)`)
	fill(t, db, 200, 260)
	if s.calls < 4 || !c.Anchor().Equal(s.kept()[1]) {
		t.Fatalf("store calls %d; current %+v; stored %+v", s.calls, c.Anchor(), s.kept()[1])
	}
	c.Stop()
	if _, err := aeadvfs.StartContinuous(context.Background(), db, s.store, s.kept()[1]); err != nil {
		t.Fatalf("incremental anchor differs from a full scan: %v", err)
	}
	if err := check(db, 260); err != nil {
		t.Fatal(err)
	}
}

// TestContinuousDetectsRollback: an older copy of the files matches neither
// kept anchor, even one taken right after a commit, with no anchor call in
// between.
func TestContinuousDetectsRollback(t *testing.T) {
	name, _ := newVFS(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "c.db")
	s := &anchorStore{}
	c, err := startContinuous(t, path, name, s)
	if err != nil {
		t.Fatal(err)
	}
	db := openFull(t, path, name)
	fill(t, db, 0, 20)
	old := snapshot(t, dir, "c.db")
	fill(t, db, 20, 21)
	c.Stop()
	if _, err := startContinuous(t, filepath.Join(old, "c.db"), name, s, s.kept()...); !errors.Is(err, aeadvfs.ErrAnchorMismatch) {
		t.Fatalf("rolled back copy accepted: %v", err)
	}
	if _, err := startContinuous(t, path, name, s, s.kept()...); err != nil {
		t.Fatalf("current file refused: %v", err)
	}
}

// TestContinuousStoreFailure: a failing store fails the commit, and the
// data stays as before.
func TestContinuousStoreFailure(t *testing.T) {
	name, _ := newVFS(t)
	path := filepath.Join(t.TempDir(), "c.db")
	s := &anchorStore{}
	if _, err := startContinuous(t, path, name, s); err != nil {
		t.Fatal(err)
	}
	db := openFull(t, path, name)
	fill(t, db, 0, 10)
	s.fail = errors.New("disk full")
	if _, err := db.Exec(`INSERT INTO t (id, v) VALUES (99, 'x')`); err == nil {
		t.Fatal("commit succeeded without its anchor")
	}
	s.fail = nil
	if err := check(db, 10); err != nil {
		t.Fatal(err)
	}
}

func TestContinuousNeedsWAL(t *testing.T) {
	name, _ := newVFS(t)
	db := open(t, filepath.Join(t.TempDir(), "c.db"), name, "DELETE")
	fill(t, db, 0, 1)
	if _, err := aeadvfs.StartContinuous(context.Background(), db, (&anchorStore{}).store); !errors.Is(err, aeadvfs.ErrNotWAL) {
		t.Fatalf("rollback journal: %v", err)
	}
}

func TestContinuousAnchorText(t *testing.T) {
	a := aeadvfs.ContinuousAnchor{Pages: 7}
	a.Sum[0], a.Sum[31] = 1, 2
	text, _ := a.MarshalText()
	var b aeadvfs.ContinuousAnchor
	if err := b.UnmarshalText(text); err != nil || !a.Equal(b) {
		t.Fatalf("%s: %+v %v", text, b, err)
	}
	if err := b.UnmarshalText([]byte("pcl-anchor/1:7:00")); err == nil {
		t.Error("file anchor accepted as continuous")
	}
}
