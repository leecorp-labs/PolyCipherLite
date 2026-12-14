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

type holder struct {
	mu    sync.Mutex
	holds int
}

func (h *holder) Hold(fn func() error) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.holds++
	return fn()
}

// TestCheckpointer (ARCHITECTURE D41): with checkpoints off in the writes,
// the Checkpointer copies the WAL into the file, truncates it past its
// limits, holding the writers past the hard one, and the data stays whole.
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
	waitFor(t, func() bool { return cp.Stats().Truncates > 0 && walFile(t, path) == 0 })
	if s := cp.Stats(); s.Checkpoints == 0 || s.Lag != 0 || h.holds != 0 {
		t.Fatalf("soft: %+v, holds %d", s, h.holds)
	}
	cp.Set(aeadvfs.CheckpointSettings{Every: 20 * time.Millisecond, HardLimit: 64 << 10})
	fill(t, db, 2000, 4000)
	waitFor(t, func() bool { return cp.Stats().Forced > 0 })
	if h.holds == 0 {
		t.Fatal("hard limit did not hold the writers")
	}
	cp.Stop()
	if err := check(db, 4000); err != nil {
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

// TestSoftTruncateNeverStallsWriters: with writers going all the time and a
// tiny soft limit, no write fails or waits long (the soft truncate never
// copies frames holding the write lock), and once they pause the WAL is
// truncated.
func TestSoftTruncateNeverStallsWriters(t *testing.T) {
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
	cp, err := aeadvfs.StartCheckpointer(db, path, nil, aeadvfs.CheckpointSettings{Every: 5 * time.Millisecond, SoftLimit: 16 << 10})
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
				if _, err := db.Exec(`INSERT INTO t (id, v) VALUES (?, ?)`, 1000000+w*1000000+i, "value"); err != nil {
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
	// Writers that never pause keep the soft truncate from running (the
	// hard limit is for that); once they pause, the WAL is truncated.
	waitFor(t, func() bool { return cp.Stats().Truncates > 0 && walFile(t, path) == 0 })
}
