package policy_test

import (
	"errors"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/codec"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"github.com/leecorp-labs/PolyCipherLite/policy"
)

var notesPolicy = policy.Policy{Tables: []policy.Table{{
	Name: "notes", RowKey: "id", AutoIncrement: true,
	Columns: []policy.Column{{Name: "body", Encrypted: true, Index: "body_idx"}, {Name: "author"}},
}}}

func notesKeyring(t *testing.T) *keyring.Keyring {
	t.Helper()
	r := keyring.New()
	if _, err := r.Rotate(codec.Purpose("notes", "body")); err != nil {
		t.Fatal(err)
	}
	return r
}

// TestAutoIncrement: SQLite assigns the key, the encrypted column is sealed
// with it, and the row reads back and is found by its blind index.
func TestAutoIncrement(t *testing.T) {
	d := newDB(t, sqlDB(t), notesPolicy, notesKeyring(t))
	for i, body := range []string{"first", "second", "third"} {
		id, err := d.Insert(ctx, "notes", policy.Row{"body": body, "author": "ana"})
		if err != nil || id != int64(i+1) {
			t.Fatalf("insert %q: id %v, %v", body, id, err)
		}
	}
	row, err := d.Get(ctx, "notes", int64(2))
	if err != nil || row["body"] != "second" || row["author"] != "ana" {
		t.Fatalf("Get: %v %v", row, err)
	}
	if rows, err := d.FindBy(ctx, "notes", "body", "third"); err != nil || len(rows) != 1 || rows[0]["id"] != int64(3) {
		t.Fatalf("FindBy: %v %v", rows, err)
	}
}

// TestAutoIncrementEdgeCases: an empty row gets a key, and an explicit key
// is still accepted.
func TestAutoIncrementEdgeCases(t *testing.T) {
	d := newDB(t, sqlDB(t), notesPolicy, notesKeyring(t))
	if id, err := d.Insert(ctx, "notes", policy.Row{}); err != nil || id != int64(1) {
		t.Fatalf("empty row: %v %v", id, err)
	}
	if id, err := d.Insert(ctx, "notes", policy.Row{"id": 100, "body": "explicit"}); err != nil || id != 100 {
		t.Fatalf("explicit key: %v %v", id, err)
	}
	if row, err := d.Get(ctx, "notes", 100); err != nil || row["body"] != "explicit" {
		t.Fatalf("explicit key read back: %v %v", row, err)
	}
}

// TestAutoIncrementIsAtomic: a refused encrypted column leaves no row behind.
func TestAutoIncrementIsAtomic(t *testing.T) {
	db := sqlDB(t)
	admin := newDB(t, db, notesPolicy, notesKeyring(t))
	noKeys := newDB(t, db, notesPolicy, keyring.New())
	if _, err := noKeys.Insert(ctx, "notes", policy.Row{"body": "secret", "author": "bob"}); !errors.Is(err, policy.ErrNoAccess) {
		t.Fatalf("insert without the key: %v", err)
	}
	if rows, err := admin.FindBy(ctx, "notes", "author", "bob"); err != nil || len(rows) != 0 {
		t.Fatalf("a refused insert left a row: %v %v", rows, err)
	}
}
