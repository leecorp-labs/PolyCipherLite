package rotation_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/codec"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"github.com/leecorp-labs/PolyCipherLite/policy"
	"github.com/ncruces/go-sqlite3/driver"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/audit"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/instance"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/rotation"
)

var (
	ctx     = context.Background()
	purpose = codec.Purpose("notes", "body")
	notes   = policy.Policy{Tables: []policy.Table{{Name: "notes", RowKey: "id", Columns: []policy.Column{{Name: "body", Encrypted: true}}}}}
)

// fake is an instance with one table of rows, and its users.
type fake struct {
	ring      *keyring.Keyring
	db        *policy.DB
	due       []instance.Rotation
	delivered int
	failUsers bool
}

func (f *fake) RotateTable(_ context.Context, db, table, _ string) (instance.Rotation, error) {
	if table != "notes" {
		return instance.Rotation{}, instance.ErrUnknownTable
	}
	_, err := f.ring.Rotate(purpose)
	return instance.Rotation{Database: db, Table: table, Purposes: []string{purpose}}, err
}

func (f *fake) DueRotations(time.Duration, time.Time) []instance.Rotation { return f.due }

func (f *fake) EncryptedTables() []instance.Rotation {
	return []instance.Rotation{{Database: "main", Table: "notes", Purposes: []string{purpose}}}
}

func (f *fake) TableDB(_, table string) (*policy.DB, error) {
	if table != "notes" {
		return nil, instance.ErrUnknownTable
	}
	return f.db, nil
}

func (f *fake) KeysChanged([]string) error {
	if f.failUsers {
		return errors.New("disk full")
	}
	f.delivered++
	return nil
}

func newService(t *testing.T, rows int, set rotation.Settings) (*rotation.Service, *fake, *bytes.Buffer) {
	t.Helper()
	db, err := driver.Open("file:" + filepath.Join(t.TempDir(), "r.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	f := &fake{ring: keyring.New()}
	_, _ = f.ring.Rotate(purpose)
	if f.db, err = policy.New(db, notes, f.ring); err != nil {
		t.Fatal(err)
	}
	if err := f.db.CreateTables(ctx); err != nil {
		t.Fatal(err)
	}
	for i := range rows {
		if _, err := f.db.Insert(ctx, "notes", policy.Row{"id": fmt.Sprint(i), "body": "text"}); err != nil {
			t.Fatal(err)
		}
	}
	var log bytes.Buffer
	return &rotation.Service{Tables: f, Users: f, Audit: audit.New(&log), Settings: set}, f, &log
}

func expectPending(t *testing.T, s *rotation.Service, want int) {
	t.Helper()
	if n, err := s.Pending(ctx, "main", "notes"); err != nil || n != want {
		t.Fatalf("pending = %d (%v); want %d", n, err, want)
	}
}

func pendingOf(t *testing.T, s *rotation.Service) int {
	t.Helper()
	n, err := s.Pending(ctx, "main", "notes")
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// TestManualMode: a cycle rotates what is due but re-encrypts nothing;
// asked by hand, it does.
func TestManualMode(t *testing.T) {
	s, f, log := newService(t, 10, rotation.Settings{MaxAge: time.Hour, Batch: 3, Budget: time.Minute})
	f.due = f.EncryptedTables()
	s.Cycle(ctx, time.Now())
	expectPending(t, s, 10)
	out, err := s.Reencrypt(ctx, "main", "notes", "ana")
	if err != nil || out.Values != 10 || !out.Done || f.delivered != 1 {
		t.Fatalf("by hand: %+v %v, delivered %d", out, err, f.delivered)
	}
	expectPending(t, s, 0)
	for _, want := range []string{`"event":"keys.rotate","user":"schedule"`, `"event":"keys.reencrypt","user":"ana","detail":"main.notes values=10 unreadable=0 done=true"`} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("audit lacks %s:\n%s", want, log)
		}
	}
}

// TestAutoModeAndBudget: a short budget spreads the table over cycles, each
// going on from where the last one stopped; a finished table is covered
// again after a rotation.
func TestAutoModeAndBudget(t *testing.T) {
	s, _, _ := newService(t, 10, rotation.Settings{Auto: true, Batch: 4, Budget: 5 * time.Millisecond})
	if err := s.Table(ctx, "main", "notes", "ana"); err != nil {
		t.Fatal(err)
	}
	for _, left := range []int{6, 2, 0, 0} {
		s.Cycle(ctx, time.Now())
		expectPending(t, s, left)
	}
	s.Settings.Budget = time.Minute
	_ = s.Table(ctx, "main", "notes", "ana")
	expectPending(t, s, 10)
	s.Cycle(ctx, time.Now())
	expectPending(t, s, 0)
}

// TestWindow: outside the window the automatic mode waits; by hand it runs.
func TestWindow(t *testing.T) {
	w, err := rotation.ParseWindow("22:00-05:00")
	if err != nil {
		t.Fatal(err)
	}
	s, _, _ := newService(t, 5, rotation.Settings{Auto: true, Batch: 100, Budget: time.Minute, Window: w})
	_ = s.Table(ctx, "main", "notes", "ana")
	at := func(h, m int) time.Time { return time.Date(2026, 12, 11, h, m, 0, 0, time.UTC) }
	for _, closed := range []time.Time{at(5, 0), at(12, 0), at(21, 59)} {
		s.Cycle(ctx, closed)
		expectPending(t, s, 5)
	}
	if end, open := w.Until(at(23, 30)); !open || !end.Equal(at(23, 30).Add(5*time.Hour+30*time.Minute)) {
		t.Fatalf("until: %s %t", end, open)
	}
	s.Cycle(ctx, at(4, 59))
	expectPending(t, s, 0)
	for _, bad := range []string{"22:00", "25:00-05:00", "05:00-05:00", "a-b"} {
		if _, err := rotation.ParseWindow(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// TestNothingReencryptedBeforeDelivery: while the new keys cannot reach the
// users, values stay under the keys they hold; delivery is tried again.
func TestNothingReencryptedBeforeDelivery(t *testing.T) {
	s, f, log := newService(t, 5, rotation.Settings{Auto: true, Batch: 100, Budget: time.Minute})
	f.failUsers = true
	if err := s.Table(ctx, "main", "notes", "ana"); err == nil {
		t.Fatal("delivery failure not reported")
	}
	s.Cycle(ctx, time.Now())
	expectPending(t, s, 5)
	if !strings.Contains(log.String(), "disk full") {
		t.Fatalf("not audited: %s", log)
	}
	f.failUsers = false
	s.Cycle(ctx, time.Now())
	expectPending(t, s, 0)
}

// TestRunStops: with nothing to do Run waits for new settings (D42), which
// start a cycle at once; it ends with ctx.
func TestRunStops(t *testing.T) {
	s, f, _ := newService(t, 5, rotation.Settings{})
	_, _ = f.ring.Rotate(purpose) // the 5 values are now under the older key
	c, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); s.Run(c) }()
	time.Sleep(50 * time.Millisecond)
	expectPending(t, s, 5) // off: nothing re-encrypted
	s.SetSettings(rotation.Settings{Auto: true, Interval: time.Hour, Budget: time.Minute, Batch: 100})
	deadline := time.Now().Add(5 * time.Second)
	for pendingOf(t, s) > 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	expectPending(t, s, 0)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not end with its context")
	}
}
