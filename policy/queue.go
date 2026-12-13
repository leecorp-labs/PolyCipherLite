package policy

import (
	"sync"
	"sync/atomic"
)

// WriteQueue makes the writes of every DB that shares it wait their turn in
// the process (PROPOSALS P14, ARCHITECTURE D41). SQLite takes one writer at a
// time and a writer that finds the lock taken sleeps and tries again, in no
// order, so under load a few writes wait long while others go on; in turn
// they wait little and evenly. Reads never go through it. It can be turned
// off and on at any time; the zero value is on.
type WriteQueue struct {
	mu  sync.Mutex
	off atomic.Bool
}

// SetOn turns the queue on or off; writes already waiting keep their turn.
func (q *WriteQueue) SetOn(on bool) { q.off.Store(!on) }

// On reports whether writes wait their turn.
func (q *WriteQueue) On() bool { return !q.off.Load() }

// Do runs fn in turn when the queue is on, at once when it is off.
func (q *WriteQueue) Do(fn func() error) error {
	if q == nil || q.off.Load() {
		return fn()
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return fn()
}

// Hold runs fn with every queued write waiting, on or off: for work that
// needs the writers stopped, such as truncating the WAL.
func (q *WriteQueue) Hold(fn func() error) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	return fn()
}

// WithWriteQueue makes the writes of the DB (Insert, Update, Delete,
// re-encryption) wait their turn in q, which several DBs over one database
// share.
func WithWriteQueue(q *WriteQueue) Option { return func(d *DB) { d.queue = q } }

// write runs fn in the turn of the DB's queue, if it has one.
func (d *DB) write(fn func() error) error { return d.queue.Do(fn) }
