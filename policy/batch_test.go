package policy_test

import (
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/codec"
	"github.com/leecorp-labs/PolyCipherLite/policy"
)

// rotated returns a table of five users whose salary and e-mail keys were
// just rotated.
func rotated(t *testing.T) (*policy.DB, *sql.DB) {
	t.Helper()
	r, db := adminKeyring(t), sqlDB(t)
	d := newDB(t, db, usersPolicy, r)
	fiveUsers(t, d)
	for _, c := range []string{"email", "salary"} {
		if _, err := r.Rotate(codec.Purpose("users", c)); err != nil {
			t.Fatal(err)
		}
	}
	return d, db
}

func expectPending(t *testing.T, d *policy.DB, want int) {
	t.Helper()
	if n, err := d.PendingValues(ctx, "users"); err != nil || n != want {
		t.Fatalf("pending = %d (%v); want %d", n, err, want)
	}
}

// TestReencryptBatch: batches of two rows move ten values to the new keys,
// rows stay readable and searchable at every step, and nothing is left.
func TestReencryptBatch(t *testing.T) {
	d, _ := rotated(t)
	expectPending(t, d, 10)
	var pos int64
	for _, want := range []policy.Batch{{Values: 4, Next: 2}, {Values: 4, Next: 4}, {Values: 2, Next: 5, Done: true}} {
		b, err := d.ReencryptBatch(ctx, "users", pos, 2)
		if err != nil || b != want {
			t.Fatalf("batch: %+v %v; want %+v", b, err, want)
		}
		pos = b.Next
		expectSalary(t, d, "4", 4)
	}
	expectPending(t, d, 0)
	if rows, err := d.FindBy(ctx, "users", "email", "u3@x"); err != nil || len(rows) != 1 || rows[0]["id"] != "3" {
		t.Fatalf("search after re-encryption: %v %v", rows, err)
	}
	if c, err := d.CheckTable(ctx, "users"); err != nil || c != (policy.Check{Values: 10}) {
		t.Fatalf("check: %+v %v", c, err)
	}
}

// TestReencryptBatchKeepsDamage: a damaged value is counted and left as it
// is; the others move on.
func TestReencryptBatchKeepsDamage(t *testing.T) {
	d, db := rotated(t)
	if _, err := db.Exec(`UPDATE users SET salary = substr(salary, 1, 20) || zeroblob(length(salary) - 20) WHERE id = '2'`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE users SET salary = CAST(salary AS BLOB)`); err != nil {
		t.Fatal(err)
	}
	var before, after []byte
	_ = db.QueryRow(`SELECT salary FROM users WHERE id = '2'`).Scan(&before)
	b, err := d.ReencryptBatch(ctx, "users", 0, 100)
	if err != nil || b.Values != 9 || b.Unreadable != 1 || !b.Done {
		t.Fatalf("batch: %+v %v", b, err)
	}
	_ = db.QueryRow(`SELECT salary FROM users WHERE id = '2'`).Scan(&after)
	if len(before) == 0 || string(before) != string(after) {
		t.Fatal("damaged value was changed")
	}
	expectPending(t, d, 1)
	if c, _ := d.CheckTable(ctx, "users"); c.Unreadable != 1 {
		t.Fatalf("check: %+v", c)
	}
}

// TestReencryptBatchFailureRollsBack: an error while writing leaves every
// value of the batch as it was, and the next try succeeds.
func TestReencryptBatchFailureRollsBack(t *testing.T) {
	d, db := rotated(t)
	if _, err := db.Exec(`CREATE TRIGGER stop BEFORE UPDATE ON users WHEN old.id = '3' BEGIN SELECT RAISE(ABORT, 'disk'); END`); err != nil {
		t.Fatal(err)
	}
	if b, err := d.ReencryptBatch(ctx, "users", 0, 100); err == nil || b.Values != 0 {
		t.Fatalf("batch: %+v %v", b, err)
	}
	expectPending(t, d, 10)
	if _, err := db.Exec(`DROP TRIGGER stop`); err != nil {
		t.Fatal(err)
	}
	if b, err := d.ReencryptBatch(ctx, "users", 0, 100); err != nil || b.Values != 10 {
		t.Fatalf("second try: %+v %v", b, err)
	}
}

// TestReencryptBatchReadBack: a value that does not read back identical
// rolls the batch back.
func TestReencryptBatchReadBack(t *testing.T) {
	d, db := rotated(t)
	if _, err := db.Exec(`CREATE TRIGGER bad AFTER UPDATE OF salary ON users BEGIN UPDATE users SET salary = x'00' WHERE id = new.id; END`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ReencryptBatch(ctx, "users", 0, 100); !errors.Is(err, policy.ErrVerify) {
		t.Fatalf("altered write: %v", err)
	}
	expectPending(t, d, 10)
	expectSalary(t, d, "2", 2)
}

// TestWriteQueue: queued writes run one at a time, all of them, also when
// the queue is turned off and on meanwhile; Hold stops them.
func TestWriteQueue(t *testing.T) {
	var q policy.WriteQueue
	db := sqlDB(t)
	d := newDB(t, db, usersPolicy, adminKeyring(t), policy.WithWriteQueue(&q))
	errs := make(chan error, 40)
	for i := range 40 {
		go func() {
			if i == 20 {
				q.SetOn(false)
				q.SetOn(true)
			}
			_, err := d.Insert(ctx, "users", policy.Row{"id": fmt.Sprint(i), "salary": int64(i)})
			errs <- err
		}()
	}
	for range 40 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	expectSalary(t, d, "39", 39)
	held := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_ = q.Hold(func() error {
			close(held)
			go func() { done <- d.Update(ctx, "users", "1", policy.Row{"salary": int64(100)}) }()
			select {
			case err := <-done:
				t.Errorf("a write ran while the queue was held: %v", err)
				done <- err // let the test go on
			case <-time.After(50 * time.Millisecond):
			}
			return nil
		})
	}()
	<-held
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	expectSalary(t, d, "1", 100)
}

// TestWriteQueuePriority (ARCHITECTURE D41): writes go before background
// work (re-encryption); background work still runs under constant writing
// once it has waited LowPatience.
func TestWriteQueuePriority(t *testing.T) {
	var q policy.WriteQueue
	release := make(chan struct{})
	busy := make(chan struct{})
	go func() {
		_ = q.Do(func() error { close(busy); <-release; return nil })
	}()
	<-busy
	var order []string
	var mu sync.Mutex
	note := func(s string) func() error {
		return func() error { mu.Lock(); order = append(order, s); mu.Unlock(); return nil }
	}
	done := make(chan struct{}, 2)
	go func() { _ = q.DoLow(note("background")); done <- struct{}{} }()
	time.Sleep(20 * time.Millisecond) // the background turn arrives first
	go func() { _ = q.Do(note("write")); done <- struct{}{} }()
	time.Sleep(20 * time.Millisecond)
	close(release)
	<-done
	<-done
	if fmt.Sprint(order) != "[write background]" {
		t.Fatalf("order: %v", order)
	}

	// Writes without pause: the background turn still gets in after its patience.
	stop := make(chan struct{})
	var writers sync.WaitGroup
	for range 4 {
		writers.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
					_ = q.Do(func() error { time.Sleep(time.Millisecond); return nil })
				}
			}
		})
	}
	time.Sleep(50 * time.Millisecond) // the writers are going
	start := time.Now()
	_ = q.DoLow(func() error { return nil })
	waited := time.Since(start)
	close(stop)
	writers.Wait()
	if waited < policy.LowPatience/2 || waited > 3*policy.LowPatience {
		t.Fatalf("background turn waited %s under constant writes (patience %s)", waited, policy.LowPatience)
	}
}
