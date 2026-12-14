package aeadvfs

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// Background checkpoints (PROPOSALS P14, ARCHITECTURE D41). SQLite copies
// the WAL into the database file inside whichever write commits past 1000
// pages: that request pays for it while the other writers wait, and under
// load some wait seconds. The Checkpointer copies it instead, from its own
// connection, every few moments, never waiting. While readers keep the WAL
// in use it cannot start over and grows: past the soft limit the
// Checkpointer tries to truncate it, never waiting; past the hard limit it
// truncates it with the writers held, which makes them wait a moment.
//
// Open every connection of the database with NoAutoCheckpoint, or SQLite
// still checkpoints inside the writes.

// NoAutoCheckpoint turns off the checkpoints SQLite runs inside the writes.
const NoAutoCheckpoint = "PRAGMA wal_autocheckpoint=0"

// CheckpointSettings tunes a Checkpointer; Set changes them at any time.
type CheckpointSettings struct {
	Every     time.Duration // between checkpoints; at least 10 ms (default 1 s)
	SoftLimit int64         // WAL size past which it tries to truncate it, never waiting; 0 = never
	HardLimit int64         // WAL size past which it truncates it, writers held; 0 = never
}

// CheckpointStats tells how the WAL keeps up.
type CheckpointStats struct {
	WALSize     int64 // bytes, at the last look
	Lag         int64 // WAL frames not yet copied into the file, at the last look
	Checkpoints int64 // checkpoints run
	Truncates   int64 // truncations past the soft limit
	Forced      int64 // truncations past the hard limit, writers held
}

// Writers stops the writes of the database while hold runs
// (policy.WriteQueue).
type Writers interface {
	Hold(func() error) error
}

// Checkpointer runs background checkpoints for one database.
type Checkpointer struct {
	conn    *sql.Conn
	wal     string
	writers Writers
	set     atomic.Pointer[CheckpointSettings]
	wake    chan struct{}
	stop    context.CancelFunc
	done    chan struct{}

	mu    sync.Mutex
	stats CheckpointStats
}

// StartCheckpointer starts the checkpoints of the database at path, open as
// db; writers (may be nil) are held for a truncation past the hard limit.
// It keeps one connection of db until Stop.
func StartCheckpointer(db *sql.DB, path string, writers Writers, s CheckpointSettings) (*Checkpointer, error) {
	ctx, stop := context.WithCancel(context.Background())
	conn, err := db.Conn(ctx)
	if err != nil {
		stop()
		return nil, err
	}
	if _, err := conn.ExecContext(ctx, `PRAGMA busy_timeout=0`); err != nil { // never waits: tries again later
		stop()
		return nil, errors.Join(err, conn.Close())
	}
	c := &Checkpointer{conn: conn, wal: path + "-wal", writers: writers, wake: make(chan struct{}, 1), stop: stop, done: make(chan struct{})}
	c.Set(s)
	go c.run(ctx)
	return c, nil
}

// Set changes the settings; they apply from the next round.
func (c *Checkpointer) Set(s CheckpointSettings) {
	if s.Every < 10*time.Millisecond {
		s.Every = time.Second
	}
	c.set.Store(&s)
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// Settings returns the current settings.
func (c *Checkpointer) Settings() CheckpointSettings { return *c.set.Load() }

// Stats returns how the WAL keeps up.
func (c *Checkpointer) Stats() CheckpointStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stats
}

// Stop ends the checkpoints and gives the connection back.
func (c *Checkpointer) Stop() {
	c.stop()
	<-c.done
	_ = c.conn.Close()
}

func (c *Checkpointer) run(ctx context.Context) {
	defer close(c.done)
	for {
		c.round(ctx)
		t := time.NewTimer(c.Settings().Every)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-c.wake:
			t.Stop()
		case <-t.C:
		}
	}
}

// round copies the WAL into the file and keeps it within its limits.
func (c *Checkpointer) round(ctx context.Context) {
	s := c.Settings()
	busy, logFrames, done, err := c.checkpoint(ctx, "PASSIVE")
	size := walSize(c.wal)
	c.mu.Lock()
	if err == nil {
		c.stats.Checkpoints++
		c.stats.Lag = logFrames - done
	}
	c.stats.WALSize = size
	c.mu.Unlock()
	_ = busy
	switch {
	case s.HardLimit > 0 && size > s.HardLimit:
		c.truncate(ctx, true)
	case s.SoftLimit > 0 && size > s.SoftLimit && err == nil && logFrames == done:
		// Only once the passive checkpoint copied every frame: then TRUNCATE
		// just resets the WAL. With frames left it would copy them holding
		// the write lock, and a writer waiting longer than its busy_timeout
		// would fail with "database is locked".
		c.truncate(ctx, false)
	}
}

// truncate brings the WAL back to empty: never waiting (soft), or with the
// writers held and waiting for the readers (forced).
func (c *Checkpointer) truncate(ctx context.Context, forced bool) {
	try := func() error {
		busy, _, _, err := c.checkpoint(ctx, "TRUNCATE")
		if err == nil && busy != 0 {
			err = errBusy
		}
		return err
	}
	var err error
	if forced && c.writers != nil {
		err = c.writers.Hold(func() error { return c.waiting(ctx, try) })
	} else if forced {
		err = c.waiting(ctx, try)
	} else {
		err = try()
	}
	if err != nil {
		return
	}
	c.mu.Lock()
	if forced {
		c.stats.Forced++
	} else {
		c.stats.Truncates++
	}
	c.stats.WALSize = walSize(c.wal)
	c.mu.Unlock()
}

var errBusy = errors.New("aeadvfs: WAL in use")

// waiting runs fn with a busy timeout, for a forced truncation.
func (c *Checkpointer) waiting(ctx context.Context, fn func() error) error {
	if _, err := c.conn.ExecContext(ctx, `PRAGMA busy_timeout=5000`); err != nil {
		return err
	}
	err := fn()
	_, rerr := c.conn.ExecContext(ctx, `PRAGMA busy_timeout=0`)
	return errors.Join(err, rerr)
}

func (c *Checkpointer) checkpoint(ctx context.Context, mode string) (busy, logFrames, done int64, err error) {
	err = c.conn.QueryRowContext(ctx, `PRAGMA wal_checkpoint(`+mode+`)`).Scan(&busy, &logFrames, &done) // mode is a constant
	return busy, logFrames, done, err
}

func walSize(path string) int64 {
	info, err := os.Stat(path) // #nosec G304 -- next to the database file
	if err != nil {
		return 0
	}
	return info.Size()
}
