package policy_test

import (
	"database/sql"
	"errors"
	"testing"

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
