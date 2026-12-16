package policy

import (
	"sync"
	"sync/atomic"
	"time"
)

// WriteQueue makes the writes of every DB that shares it wait their turn in
// the process (PROPOSALS P14, ARCHITECTURE D41). SQLite takes one writer at a
// time and a writer that finds the lock taken sleeps and tries again, in no
// order, so under load a few writes wait long while others go on; in turn
// they wait little and evenly. Reads never go through it. It can be turned
// off and on at any time; the zero value is on.
//
// Writes come first: background work (DoLow, such as re-encryption
// batches) runs only when no write is waiting, unless it has waited longer
// than LowPatience, so it still moves forward under constant writing.
type WriteQueue struct {
	mu      sync.Mutex
	cond    *sync.Cond
	busy    bool      // a turn is running
	writers int       // writes (Do, Hold) waiting
	lows    []lowTurn // background turns waiting, in order of arrival
	seq     uint64
	off     atomic.Bool
}

type lowTurn struct {
	id    uint64
	since time.Time
}

// LowPatience is how long a background turn (DoLow) lets writes go first.
const LowPatience = time.Second

// SetOn turns the queue on or off; writes already waiting keep their turn.
func (q *WriteQueue) SetOn(on bool) { q.off.Store(!on) }

// On reports whether writes wait their turn.
func (q *WriteQueue) On() bool { return !q.off.Load() }

// Do runs a write in its turn when the queue is on, at once when it is off.
// Writes go before background turns.
func (q *WriteQueue) Do(fn func() error) error {
	if q == nil || q.off.Load() {
		return fn()
	}
	q.acquire()
	defer q.release()
	return fn()
}

// DoLow runs background work (re-encryption batches) in its turn when the
// queue is on, after the writes waiting, unless it waited longer than
// LowPatience; at once when the queue is off.
func (q *WriteQueue) DoLow(fn func() error) error {
	if q == nil || q.off.Load() {
		return fn()
	}
	q.acquireLow()
	defer q.release()
	return fn()
}

// Hold runs fn with every queued write waiting, on or off: for work that
// needs the writers stopped, such as starting the WAL over. It has the
// priority of a write.
func (q *WriteQueue) Hold(fn func() error) error {
	q.acquire()
	defer q.release()
	return fn()
}

func (q *WriteQueue) init() {
	if q.cond == nil {
		q.cond = sync.NewCond(&q.mu)
	}
}

// lowDue reports whether the oldest background turn waited past its
// patience; q.mu held.
func (q *WriteQueue) lowDue() bool {
	return len(q.lows) > 0 && time.Since(q.lows[0].since) >= LowPatience
}

func (q *WriteQueue) acquire() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.init()
	q.writers++
	for q.busy || q.lowDue() {
		q.cond.Wait()
	}
	q.writers--
	q.busy = true
}

func (q *WriteQueue) acquireLow() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.init()
	q.seq++
	me := q.seq
	q.lows = append(q.lows, lowTurn{id: me, since: time.Now()})
	wake := time.AfterFunc(LowPatience, func() { // its patience ends: look again
		q.mu.Lock()
		q.cond.Broadcast()
		q.mu.Unlock()
	})
	defer wake.Stop()
	for q.busy || q.lows[0].id != me || (q.writers > 0 && !q.lowDue()) {
		q.cond.Wait()
	}
	q.lows = q.lows[1:]
	q.busy = true
}

func (q *WriteQueue) release() {
	q.mu.Lock()
	q.busy = false
	q.cond.Broadcast()
	q.mu.Unlock()
}

// WithWriteQueue makes the writes of the DB (Insert, Update, Delete,
// re-encryption) wait their turn in q, which several DBs over one database
// share.
func WithWriteQueue(q *WriteQueue) Option { return func(d *DB) { d.queue = q } }

// WithLowPriority makes the writes of the DB background work in its queue
// (DoLow): for a DB used only to re-encrypt, so it never delays the writes
// of users.
func WithLowPriority() Option { return func(d *DB) { d.low = true } }

// write runs fn in the turn of the DB's queue, if it has one.
func (d *DB) write(fn func() error) error {
	if d.low {
		return d.queue.DoLow(fn)
	}
	return d.queue.Do(fn)
}
