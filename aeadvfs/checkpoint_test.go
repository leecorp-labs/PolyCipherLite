package aeadvfs_test

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/aeadvfs"
	"github.com/ncruces/go-sqlite3"
)

// holder is a queue of writers, as policy.WriteQueue: writes and the
// Checkpointer's holds take turns.
type holder struct {
	mu    sync.Mutex
	stats sync.Mutex
	holds int
}

func (h *holder) Hold(fn func() error) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.stats.Lock()
	h.holds++
	h.stats.Unlock()
	return fn()
}

// Do runs one write in its turn.
func (h *holder) Do(fn func() error) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return fn()
}

func (h *holder) count() int {
	h.stats.Lock()
	defer h.stats.Unlock()
	return h.holds
}

// TestCheckpointer (ARCHITECTURE D41): with checkpoints off in the writes,
// the Checkpointer copies the WAL into the file; past the soft limit it
// restarts it in the writers' turn (later writes reuse the file instead of
// growing it); past the hard limit it truncates it to zero; the data stays
// whole.
func TestCheckpointer(t *testing.T) {
	name, _ := newVFS(t)
	path := filepath.Join(t.TempDir(), "c.db")
	db, err := aeadvfs.Open(path, name, func(c *sqlite3.Conn) error {
		return c.Exec(`PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; ` + aeadvfs.NoAutoCheckpoint)
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(4)
	fill(t, db, 0, 2000)
	if walFile(t, path) == 0 {
		t.Fatal("no WAL to checkpoint")
	}
	h := &holder{}
	cp, err := aeadvfs.StartCheckpointer(db, path, h, aeadvfs.CheckpointSettings{Every: 20 * time.Millisecond, SoftLimit: 64 << 10})
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return cp.Stats().Truncates > 0 })
	if s := cp.Stats(); s.Checkpoints == 0 || s.Lag != 0 || h.count() == 0 {
		t.Fatalf("soft: %+v, holds %d", s, h.count())
	}
	before := walFile(t, path)
	fill(t, db, 4000, 4100) // fewer pages than the WAL holds: written over its start
	if after := walFile(t, path); after > before {
		t.Fatalf("the WAL grew after a restart: %d -> %d", before, after)
	}
	cp.Set(aeadvfs.CheckpointSettings{Every: 20 * time.Millisecond, HardLimit: 64 << 10})
	fill(t, db, 2000, 4000)
	waitFor(t, func() bool { return cp.Stats().Forced > 0 })
	waitFor(t, func() bool { return walFile(t, path) == 0 })
	cp.Stop()
	if err := check(db, 4100); err != nil {
		t.Fatal(err)
	}
	if _, err := aeadvfs.KeyUsage(context.Background(), db); err != nil {
		t.Fatal(err)
	}
}

func walFile(t *testing.T, path string) int64 {
	t.Helper()
	info, err := os.Stat(path + "-wal")
	if err != nil {
		return 0
	}
	return info.Size()
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
	}
}

// TestSoftLimitNeverFailsWriters: with writers going all the time through
// the queue and a tiny soft limit, no write fails (the restart runs in the
// writers' turn, so none waits for SQLite's lock past its busy_timeout),
// and once they pause the WAL is restarted.
func TestSoftLimitNeverFailsWriters(t *testing.T) {
	name, _ := newVFS(t)
	path := filepath.Join(t.TempDir(), "s.db")
	db, err := aeadvfs.Open(path, name, func(c *sqlite3.Conn) error {
		return c.Exec(`PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; ` + aeadvfs.NoAutoCheckpoint)
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	fill(t, db, 0, 10)
	q := &holder{}
	cp, err := aeadvfs.StartCheckpointer(db, path, q, aeadvfs.CheckpointSettings{Every: 5 * time.Millisecond, SoftLimit: 16 << 10})
	if err != nil {
		t.Fatal(err)
	}
	defer cp.Stop()
	var mu sync.Mutex
	var slowest time.Duration
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	stop := time.Now().Add(2 * time.Second)
	for w := range 4 {
		wg.Go(func() {
			for i := 0; time.Now().Before(stop); i++ {
				start := time.Now()
				err := q.Do(func() error {
					_, err := db.Exec(`INSERT INTO t (id, v) VALUES (?, ?)`, 1000000+w*1000000+i, "value")
					return err
				})
				if err != nil {
					errs <- err
					return
				}
				mu.Lock()
				slowest = max(slowest, time.Since(start))
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	close(errs)
	if err := <-errs; err != nil {
		t.Fatalf("a write failed: %v", err)
	}
	if slowest > 3*time.Second {
		t.Fatalf("a write waited %s", slowest)
	}
	waitFor(t, func() bool { return cp.Stats().Truncates > 0 })
}
