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
