package policy_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/codec"
	"github.com/leecorp-labs/PolyCipherLite/policy"
)

// TestReencryptAndRetire: after a rotation the old salary key is still in
// use; Reencrypt moves every value to the new key, the old key can then be
// retired and the data still reads; key 1 of the indexed email column can
// never go (TestIndexKeyStays).
func TestReencryptAndRetire(t *testing.T) {
	r := adminKeyring(t)
	db := sqlDB(t)
	fiveUsers(t, newDB(t, db, usersPolicy, r))
	salary := codec.Purpose("users", "salary")
	if _, err := r.Rotate(salary); err != nil {
		t.Fatal(err)
	}
	d := newDB(t, db, usersPolicy, r)
	if err := d.CheckRetire(ctx, salary, 1); !errors.Is(err, policy.ErrKeyInUse) {
		t.Fatalf("old key in use: %v", err)
	}
	first, _ := d.Reencrypt(ctx)
	second, err := d.Reencrypt(ctx)
	usage, _ := d.KeyUsage(ctx)
	if first != 5 || second != 0 || err != nil || usage[salary][1] != 0 || usage[salary][2] != 5 {
		t.Fatalf("reencrypt %d then %d (%v); usage %v", first, second, err, usage)
	}
	if err := d.CheckRetire(ctx, salary, 1); err != nil {
		t.Fatal(err)
	}
	if err := r.Retire(salary, 1); err != nil {
		t.Fatal(err)
	}
	d = newDB(t, db, usersPolicy, r)
	expectSalary(t, d, "3", 3)
}

// TestIndexKeyStays: key 1 of an indexed column derives its blind index.
func TestIndexKeyStays(t *testing.T) {
	d := newDB(t, sqlDB(t), usersPolicy, adminKeyring(t))
	if err := d.CheckRetire(ctx, codec.Purpose("users", "email"), 1); !errors.Is(err, policy.ErrIndexKey) {
		t.Errorf("index key: %v", err)
	}
}

func fiveUsers(t *testing.T, d *policy.DB) {
	t.Helper()
	for i := range 5 {
		if _, err := d.Insert(ctx, "users", policy.Row{"id": fmt.Sprint(i), "email": fmt.Sprintf("u%d@x", i), "salary": int64(i)}); err != nil {
			t.Fatal(err)
		}
	}
}

func expectSalary(t *testing.T, d *policy.DB, id string, want int64) {
	t.Helper()
	row, err := d.Get(ctx, "users", id)
	if err != nil || row["salary"] != want {
		t.Fatalf("user %s: %v %v", id, row, err)
	}
}

// TestNamespace: with a namespace the keys are "column:<ns>.<table>.<col>",
// and a value copied to a database without it (or with another one) does
// not open.
func TestNamespace(t *testing.T) {
	r := adminKeyring(t)
	for _, c := range []string{"email", "salary"} {
		if _, err := r.Rotate(codec.Purpose("sales.users", c)); err != nil {
			t.Fatal(err)
		}
	}
	nsPolicy := usersPolicy
	nsPolicy.Namespace = "sales"
	db := sqlDB(t)
	d := newDB(t, db, nsPolicy, r)
	if _, err := d.Insert(ctx, "users", policy.Row{"id": "1", "salary": int64(9)}); err != nil {
		t.Fatal(err)
	}
	expectSalary(t, d, "1", 9)
	usage, _ := d.KeyUsage(ctx)
	if usage[codec.Purpose("sales.users", "salary")][1] != 1 {
		t.Fatalf("usage = %v", usage)
	}
	plain := newDB(t, db, usersPolicy, r)
	if _, err := plain.Get(ctx, "users", "1"); !errors.Is(err, codec.ErrTampered) {
		t.Errorf("value read outside its namespace: %v", err)
	}
	if err := (policy.Policy{Namespace: "Bad-NS"}).Validate(); !errors.Is(err, policy.ErrInvalidPolicy) {
		t.Errorf("bad namespace: %v", err)
	}
}

// TestBlindIndexForQueries: the index of a value equals the one stored by
// Insert, so a hand-written query can search an encrypted column.
func TestBlindIndexForQueries(t *testing.T) {
	db := sqlDB(t)
	d := newDB(t, db, usersPolicy, adminKeyring(t))
	if _, err := d.Insert(ctx, "users", policy.Row{"id": "1", "email": "ana@x"}); err != nil {
		t.Fatal(err)
	}
	idx, err := d.BlindIndex("users", "email", "ana@x")
	if err != nil {
		t.Fatal(err)
	}
	var id string
	if err := db.QueryRow(`SELECT id FROM users WHERE email_idx = ?`, idx).Scan(&id); err != nil || id != "1" {
		t.Fatalf("search by index: %q %v", id, err)
	}
	if _, err := d.BlindIndex("users", "salary", int64(1)); !errors.Is(err, policy.ErrNotSearchable) {
		t.Errorf("column without index: %v", err)
	}
	if err := (policy.Policy{Tables: []policy.Table{{Name: "pcl_x", RowKey: "id"}}}).Validate(); !errors.Is(err, policy.ErrInvalidPolicy) {
		t.Errorf("reserved prefix accepted: %v", err)
	}
}
