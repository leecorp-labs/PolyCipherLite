// Package rotation rotates table keys, delivers the new keys to the users
// and re-encrypts older values (ARCHITECTURE D38), by hand through the API
// or on a schedule inside pclited. A rotation is cheap and does not depend
// on the size of the table; re-encryption runs in small verified batches,
// within a time budget and an optional time-of-day window.
package rotation

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/policy"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/audit"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/instance"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/state"
)

// ErrBusy means a re-encryption is already running.
var ErrBusy = errors.New("rotation: a re-encryption is already running")

// pause between batches, so other writers get their turn.
const pause = 10 * time.Millisecond

// manualBudget bounds a run asked through the API, below the HTTP timeout.
const manualBudget = 20 * time.Second

// Tables is the open instance (instance.Instance).
type Tables interface {
	RotateTable(ctx context.Context, db, table, by string) (instance.Rotation, error)
	DueRotations(maxAge time.Duration, now time.Time) []instance.Rotation
	EncryptedTables() []instance.Rotation
	TableDB(db, table string) (*policy.DB, error)
}

// Deliverer gives the new keys to the users who may decrypt them
// (admin.Users).
type Deliverer interface {
	KeysChanged(purposes []string) error
}

// Settings are the schedule (PCLITE_KEY_ROTATION, PCLITE_REENCRYPT*).
type Settings struct {
	MaxAge   time.Duration // rotate keys older than this; 0 = never
	Auto     bool          // re-encrypt on schedule; false = only by hand
	Interval time.Duration // time between cycles
	Budget   time.Duration // longest re-encryption per cycle
	Batch    int           // rows per transaction
	Window   Window        // time of day of the automatic re-encryption
}

// Service rotates, delivers and re-encrypts, auditing each step.
type Service struct {
	Tables   Tables
	Users    Deliverer
	Audit    *audit.Log
	Settings Settings // initial settings; SetSettings changes them while running (D42)

	setMu sync.Mutex    // guards Settings once running
	wake  chan struct{} // Run wakes up when the settings change

	mu          sync.Mutex          // guards the fields below
	undelivered []string            // purposes whose new keys did not reach every user
	progress    map[string]position // by "<db>.<table>"

	running sync.Mutex // one re-encryption at a time
	// keys keeps a rotation and the delivery of its keys between two
	// re-encryption batches: a batch never writes with a key the sessions
	// do not hold yet (a reader would take it for tampering).
	keys sync.RWMutex
}

// position is how far re-encryption went in a table.
type position struct {
	next     int64
	done     bool // everything was covered since the last rotation
	rotation int  // a run that began before the last rotation saves nothing
}

// Table rotates the keys of one table and delivers them. by is who asked.
func (s *Service) Table(ctx context.Context, db, table, by string) error {
	s.keys.Lock()
	r, err := s.Tables.RotateTable(ctx, db, table, by)
	if err == nil {
		s.restart(r.Database + "." + r.Table)
		err = s.Deliver(r.Purposes)
	}
	s.keys.Unlock()
	s.log(audit.Record{Event: "keys.rotate", User: by, Detail: db + "." + table}, err)
	return err
}

// Deliver gives the users the keys of purposes, plus those that failed to
// reach them before. Until it succeeds nothing is re-encrypted. pclited
// calls it on opening, so a crash right after a rotation is made good.
func (s *Service) Deliver(purposes []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range purposes {
		if !slices.Contains(s.undelivered, p) {
			s.undelivered = append(s.undelivered, p)
		}
	}
	if len(s.undelivered) == 0 {
		return nil
	}
	if err := s.Users.KeysChanged(s.undelivered); err != nil {
		return err
	}
	s.undelivered = nil
	return nil
}

// Reencrypt runs one re-encryption of a table by hand, for at most
// manualBudget. Called again, it goes on from where it stopped.
func (s *Service) Reencrypt(ctx context.Context, db, table, by string) (state.Reencrypted, error) {
	if !s.running.TryLock() {
		return state.Reencrypted{}, ErrBusy
	}
	defer s.running.Unlock()
	if s.position(db + "." + table).done {
		s.restart(db + "." + table) // asked again: cover it all again
	}
	return s.reencrypt(ctx, db, table, by, time.Now().Add(min(manualBudget, s.current().Budget)))
}

// Pending counts the values of a table under older keys.
func (s *Service) Pending(ctx context.Context, db, table string) (int, error) {
	d, err := s.Tables.TableDB(db, table)
	if err != nil {
		return 0, err
	}
	return d.PendingValues(ctx, table)
}

// reencrypt runs batches until the table ends, the deadline passes or ctx
// ends, and audits the run; s.running held.
func (s *Service) reencrypt(ctx context.Context, db, table, by string, deadline time.Time) (state.Reencrypted, error) {
	out, err := s.run(ctx, db, table, deadline)
	if out.Values == 0 && out.Unreadable == 0 && err == nil {
		return out, nil
	}
	rec := audit.Record{Event: "keys.reencrypt", User: by,
		Detail: fmt.Sprintf("%s.%s values=%d unreadable=%d done=%t", db, table, out.Values, out.Unreadable, out.Done)}
	if out.Unreadable > 0 {
		rec.Severity = "security"
	}
	if errors.Is(err, context.Canceled) { // closing, or the client left; it goes on later
		s.log(rec, nil)
	} else {
		s.log(rec, err)
	}
	return out, err
}

func (s *Service) run(ctx context.Context, db, table string, deadline time.Time) (out state.Reencrypted, err error) {
	if err := s.Deliver(nil); err != nil {
		return out, err
	}
	d, err := s.Tables.TableDB(db, table)
	if err != nil {
		return out, err
	}
	key := db + "." + table
	pos := s.position(key)
	for {
		s.keys.RLock()
		b, err := d.ReencryptBatch(ctx, table, pos.next, max(s.current().Batch, 1))
		s.keys.RUnlock()
		out.Values += b.Values
		if err != nil {
			return out, err
		}
		out.Unreadable += b.Unreadable
		pos.next, pos.done = b.Next, b.Done
		if !s.save(key, pos) { // rotated meanwhile: the rows behind are old again
			pos = s.position(key)
		}
		if out.Done = pos.done; out.Done {
			return out, nil
		}
		if err := sleep(ctx, pause, nil); err != nil || !time.Now().Before(deadline) {
			return out, err
		}
	}
}

func (s *Service) position(key string) position {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.progress[key]
}

// restart makes the next run cover the whole table.
func (s *Service) restart(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.progress == nil {
		s.progress = map[string]position{}
	}
	s.progress[key] = position{rotation: s.progress[key].rotation + 1}
}

// save records pos, unless the table was rotated since pos was read.
func (s *Service) save(key string, pos position) bool {
	if pos.done {
		pos.next = 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.progress[key].rotation != pos.rotation {
		return false
	}
	if s.progress == nil {
		s.progress = map[string]position{}
	}
	s.progress[key] = pos
	return true
}

// Cycle rotates what is due and, in automatic mode inside the window,
// re-encrypts for up to the budget.
func (s *Service) Cycle(ctx context.Context, now time.Time) {
	cur := s.current()
	if cur.MaxAge > 0 {
		for _, r := range s.Tables.DueRotations(cur.MaxAge, now) {
			_ = s.Table(ctx, r.Database, r.Table, "schedule") // audited; tried again next cycle
		}
	}
	end, open := cur.Window.Until(now)
	if !cur.Auto || !open {
		return
	}
	left := cur.Budget
	if !end.IsZero() {
		left = min(left, end.Sub(now))
	}
	s.reencryptAll(ctx, time.Now().Add(left))
}

// reencryptAll goes on with every table not finished yet.
func (s *Service) reencryptAll(ctx context.Context, deadline time.Time) {
	if !s.running.TryLock() {
		return
	}
	defer s.running.Unlock()
	for _, t := range s.Tables.EncryptedTables() {
		if ctx.Err() != nil || !time.Now().Before(deadline) {
			return
		}
		if !s.position(t.Database + "." + t.Table).done {
			_, _ = s.reencrypt(ctx, t.Database, t.Table, "schedule", deadline) // audited
		}
	}
}

// Run does a cycle at start and then every Interval, until ctx ends; with
// rotation by age and the automatic mode both off it only waits for new
// settings, and new settings start a cycle at once.
func (s *Service) Run(ctx context.Context) {
	for ctx.Err() == nil {
		cur := s.current()
		if cur.MaxAge > 0 || cur.Auto {
			s.Cycle(ctx, time.Now())
		}
		interval := cur.Interval
		if interval <= 0 {
			interval = time.Hour
		}
		_ = sleep(ctx, interval, s.wakeUp())
	}
}

// SetSettings changes the settings while running (ARCHITECTURE D42).
func (s *Service) SetSettings(v Settings) {
	s.setMu.Lock()
	s.Settings = v
	s.setMu.Unlock()
	select {
	case s.wakeUp() <- struct{}{}:
	default: // a wake-up is already pending
	}
}

func (s *Service) current() Settings {
	s.setMu.Lock()
	defer s.setMu.Unlock()
	return s.Settings
}

func (s *Service) wakeUp() chan struct{} {
	s.setMu.Lock()
	defer s.setMu.Unlock()
	if s.wake == nil {
		s.wake = make(chan struct{}, 1)
	}
	return s.wake
}

func (s *Service) log(r audit.Record, err error) {
	if err != nil {
		r.Error = err.Error()
	}
	if s.Audit != nil {
		s.Audit.Write(r)
	}
}

func sleep(ctx context.Context, d time.Duration, wake <-chan struct{}) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
	case <-wake:
	}
	return nil
}
