package policy_test

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/codec"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"github.com/leecorp-labs/PolyCipherLite/policy"
	"github.com/ncruces/go-sqlite3/driver"
)

var ctx = context.Background()

// users: email searchable, salary restricted, nickname plaintext.
var usersPolicy = policy.Policy{Tables: []policy.Table{{
	Name:   "users",
	RowKey: "id",
	Columns: []policy.Column{
		{Name: "email", Encrypted: true, Index: "email_idx"},
		{Name: "salary", Encrypted: true},
		{Name: "nickname"},
	},
}}}

func adminKeyring(t *testing.T) *keyring.Keyring {
	t.Helper()
	r := keyring.New()
	for _, c := range []string{"email", "salary"} {
		if _, err := r.Rotate(codec.Purpose("users", c)); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

func sqlDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := driver.Open("file:" + filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func newDB(t *testing.T, db *sql.DB, p policy.Policy, r *keyring.Keyring, opts ...policy.Option) *policy.DB {
	t.Helper()
	d, err := policy.New(db, p, r, opts...)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.CreateTables(ctx); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestValidate(t *testing.T) {
	bad := map[string]policy.Table{
		"bad table name":     {Name: `users"; DROP TABLE x; --`, RowKey: "id"},
		"bad row key":        {Name: "t", RowKey: "Id"},
		"repeated column":    {Name: "t", RowKey: "id", Columns: []policy.Column{{Name: "a"}, {Name: "a"}}},
		"column = row key":   {Name: "t", RowKey: "id", Columns: []policy.Column{{Name: "id"}}},
		"index on plaintext": {Name: "t", RowKey: "id", Columns: []policy.Column{{Name: "a", Index: "a_idx"}}},
		"index = column":     {Name: "t", RowKey: "id", Columns: []policy.Column{{Name: "a", Encrypted: true, Index: "id"}}},
	}
	for name, tbl := range bad {
		t.Run(name, func(t *testing.T) {
			if err := (policy.Policy{Tables: []policy.Table{tbl}}).Validate(); !errors.Is(err, policy.ErrInvalidPolicy) {
				t.Fatalf("err = %v; want ErrInvalidPolicy", err)
			}
		})
	}
	twice := policy.Policy{Tables: []policy.Table{{Name: "t", RowKey: "id"}, {Name: "t", RowKey: "id"}}}
	if err := twice.Validate(); !errors.Is(err, policy.ErrInvalidPolicy) {
		t.Errorf("repeated table: %v", err)
	}
	if err := usersPolicy.Validate(); err != nil {
		t.Errorf("valid policy rejected: %v", err)
	}
}

func TestRoundTripTypes(t *testing.T) {
	d := newDB(t, sqlDB(t), usersPolicy, adminKeyring(t))
	when := time.Date(2026, 11, 30, 10, 0, 0, 123, time.UTC)
	values := []any{"text", []byte{0, 1, 2}, int64(42), 3.5, true, when, nil}
	for i, v := range values {
		if _, err := d.Insert(ctx, "users", policy.Row{"id": i, "salary": v, "nickname": "n"}); err != nil {
			t.Fatalf("insert %T: %v", v, err)
		}
		row, err := d.Get(ctx, "users", i)
		if err != nil {
			t.Fatalf("get %T: %v", v, err)
		}
		got := row["salary"]
		if tm, ok := v.(time.Time); ok {
			if !tm.Equal(got.(time.Time)) {
				t.Fatalf("time: got %v", got)
			}
			continue
		}
		if b, ok := v.([]byte); ok {
			if string(b) != string(got.([]byte)) {
				t.Fatalf("bytes: got %v", got)
			}
			continue
		}
		if got != v {
			t.Fatalf("%T: got %#v; want %#v", v, got, v)
		}
	}
	if _, err := d.Insert(ctx, "users", policy.Row{"id": 99, "salary": struct{}{}}); err == nil {
		t.Error("unsupported type accepted")
	}
}

func TestStoredValuesAreCiphertext(t *testing.T) {
	db := sqlDB(t)
	d := newDB(t, db, usersPolicy, adminKeyring(t))
	if _, err := d.Insert(ctx, "users", policy.Row{"id": 1, "email": "alice@example.com", "salary": 9000, "nickname": "ali"}); err != nil {
		t.Fatal(err)
	}
	var email, salary []byte
	var nickname string
	if err := db.QueryRow(`SELECT email, salary, nickname FROM users`).Scan(&email, &salary, &nickname); err != nil {
		t.Fatal(err)
	}
	if !codec.IsSealed(email) || !codec.IsSealed(salary) || strings.Contains(string(email), "alice") {
		t.Fatal("encrypted columns stored in plaintext")
	}
	if nickname != "ali" {
		t.Fatalf("plaintext column = %q", nickname)
	}
}

func TestFindBy(t *testing.T) {
	d := newDB(t, sqlDB(t), usersPolicy, adminKeyring(t))
	for i, e := range []string{"alice@example.com", "bob@example.com", "alice@example.com"} {
		if _, err := d.Insert(ctx, "users", policy.Row{"id": i, "email": e, "nickname": "n" + e[:3]}); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := d.FindBy(ctx, "users", "email", "alice@example.com")
	if err != nil || len(rows) != 2 {
		t.Fatalf("FindBy email: %d rows, %v", len(rows), err)
	}
	if rows, err := d.FindBy(ctx, "users", "nickname", "nbob"); err != nil || len(rows) != 1 || rows[0]["id"] != int64(1) {
		t.Fatalf("FindBy plaintext: %v %v", rows, err)
	}
	if _, err := d.FindBy(ctx, "users", "salary", 1); !errors.Is(err, policy.ErrNotSearchable) {
		t.Fatalf("FindBy without index: %v", err)
	}
}

func TestUpdateAndDelete(t *testing.T) {
	d := newDB(t, sqlDB(t), usersPolicy, adminKeyring(t))
	if _, err := d.Insert(ctx, "users", policy.Row{"id": "u1", "email": "old@example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := d.Update(ctx, "users", "u1", policy.Row{"email": "new@example.com"}); err != nil {
		t.Fatal(err)
	}
	if rows, _ := d.FindBy(ctx, "users", "email", "new@example.com"); len(rows) != 1 {
		t.Fatal("blind index not updated")
	}
	if rows, _ := d.FindBy(ctx, "users", "email", "old@example.com"); len(rows) != 0 {
		t.Fatal("old blind index still matches")
	}
	if err := d.Update(ctx, "users", "u1", policy.Row{"id": "u2"}); !errors.Is(err, policy.ErrRowKeyChange) {
		t.Fatalf("row key change: %v", err)
	}
	if err := d.Update(ctx, "users", "none", policy.Row{"email": "x"}); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("update missing row: %v", err)
	}
	if err := d.Delete(ctx, "users", "u1"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Get(ctx, "users", "u1"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("get deleted row: %v", err)
	}
}

// TestMovedValueIsRejected: copying a ciphertext to another row with raw SQL
// is detected on read.
func TestMovedValueIsRejected(t *testing.T) {
	db := sqlDB(t)
	d := newDB(t, db, usersPolicy, adminKeyring(t))
	for i, s := range []int{1000, 9000} {
		if _, err := d.Insert(ctx, "users", policy.Row{"id": i, "salary": s}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`UPDATE users SET salary = (SELECT salary FROM users WHERE id = 1) WHERE id = 0`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Get(ctx, "users", 0); !errors.Is(err, codec.ErrTampered) {
		t.Fatalf("moved value: %v; want codec.ErrTampered", err)
	}
}

func TestUnknownNames(t *testing.T) {
	d := newDB(t, sqlDB(t), usersPolicy, adminKeyring(t))
	if _, err := d.Insert(ctx, "other", policy.Row{"id": 1}); !errors.Is(err, policy.ErrUnknownTable) {
		t.Errorf("unknown table: %v", err)
	}
	if _, err := d.Insert(ctx, "users", policy.Row{"id": 1, "extra": 1}); !errors.Is(err, policy.ErrUnknownColumn) {
		t.Errorf("unknown column: %v", err)
	}
	if _, err := d.Insert(ctx, "users", policy.Row{"email": "x"}); !errors.Is(err, policy.ErrNoRowKey) {
		t.Errorf("missing row key: %v", err)
	}
}

func TestFindByColumnSelection(t *testing.T) {
	d := newDB(t, sqlDB(t), usersPolicy, adminKeyring(t))
	if _, err := d.Insert(ctx, "users", policy.Row{"id": 1, "email": "a@example.com", "salary": 5, "nickname": "a"}); err != nil {
		t.Fatal(err)
	}
	all, err := d.FindBy(ctx, "users", "email", "a@example.com")
	if err != nil || len(all) != 1 || len(all[0]) != 4 {
		t.Fatalf("default must return every column: %v %v", all, err)
	}
	some, err := d.FindBy(ctx, "users", "email", "a@example.com", "nickname")
	if err != nil || len(some) != 1 || len(some[0]) != 3 || some[0]["salary"] != nil {
		t.Fatalf("selection: %v %v", some, err)
	}
}

// TestOpenStoredValue: a value read with plain SQL opens with its row key,
// and only with it, and only with the column key.
func TestOpenStoredValue(t *testing.T) {
	db := sqlDB(t)
	admin := adminKeyring(t)
	d := newDB(t, db, usersPolicy, admin)
	if _, err := d.Insert(ctx, "users", policy.Row{"id": 7, "salary": 9000}); err != nil {
		t.Fatal(err)
	}
	var sealed []byte
	if err := db.QueryRow(`SELECT salary FROM users WHERE id = 7`).Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	if v, err := d.Open("users", "salary", int64(7), sealed); err != nil || v != int64(9000) {
		t.Fatalf("Open = %v, %v", v, err)
	}
	if _, err := d.Open("users", "salary", int64(8), sealed); !errors.Is(err, codec.ErrTampered) {
		t.Fatalf("other row key: %v", err)
	}
	support, _ := admin.Share([]string{codec.Purpose("users", "email")})
	if _, err := newDB(t, db, usersPolicy, support).Open("users", "salary", int64(7), sealed); !errors.Is(err, policy.ErrNoAccess) {
		t.Fatalf("without the key: %v", err)
	}
	if _, err := d.Open("users", "ghost", int64(7), sealed); !errors.Is(err, policy.ErrUnknownColumn) {
		t.Fatalf("unknown column: %v", err)
	}
}
