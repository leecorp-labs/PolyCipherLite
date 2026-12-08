package policy_test

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/aeadvfs"
	"github.com/leecorp-labs/PolyCipherLite/codec"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"github.com/leecorp-labs/PolyCipherLite/policy"
	"github.com/ncruces/go-sqlite3"
)

// supportSetup returns the admin view and the view of a support user whose
// keyring was shared from the admin one with the email key only. Refusals of
// the support view are appended to denied.
func supportSetup(t *testing.T, denied *[]policy.Event) (adminDB, supportDB *policy.DB) {
	t.Helper()
	db := sqlDB(t)
	admin := adminKeyring(t)
	adminDB = newDB(t, db, usersPolicy, admin)
	if _, err := adminDB.Insert(ctx, "users", policy.Row{"id": 1, "email": "alice@example.com", "salary": 9000, "nickname": "ali"}); err != nil {
		t.Fatal(err)
	}
	support, err := admin.Share([]string{codec.Purpose("users", "email")})
	if err != nil {
		t.Fatal(err)
	}
	supportDB = newDB(t, db, usersPolicy, support, policy.WithAudit(func(e policy.Event) { *denied = append(*denied, e) }))
	return adminDB, supportDB
}

// TestUserReadsGrantedColumns: a user reads the columns whose keys were
// shared with them, plus plaintext columns.
func TestUserReadsGrantedColumns(t *testing.T) {
	var denied []policy.Event
	_, support := supportSetup(t, &denied)
	row, err := support.Get(ctx, "users", 1, "email", "nickname")
	if err != nil || row["email"] != "alice@example.com" || row["nickname"] != "ali" {
		t.Fatalf("allowed columns: %v %v", row, err)
	}
	if support.Readable("users", "salary") || !support.Readable("users", "email") || !support.Readable("users", "id") {
		t.Fatal("Readable does not reflect the keyring")
	}
	if len(denied) != 0 {
		t.Fatalf("unexpected refusals: %+v", denied)
	}
}

// TestUserIsRefusedOtherColumns: columns without a key can be neither read
// nor written, each refusal is audited and the row is not changed.
func TestUserIsRefusedOtherColumns(t *testing.T) {
	var denied []policy.Event
	admin, support := supportSetup(t, &denied)
	if _, err := support.Get(ctx, "users", 1); !errors.Is(err, policy.ErrNoAccess) {
		t.Fatalf("all columns without the salary key: %v", err)
	}
	if err := support.Update(ctx, "users", 1, policy.Row{"salary": 1}); !errors.Is(err, policy.ErrNoAccess) {
		t.Fatalf("write without the salary key: %v", err)
	}
	if len(denied) != 2 || denied[0].Column != "salary" || denied[1].Op != "update" {
		t.Fatalf("refusals not audited: %+v", denied)
	}
	if row, _ := admin.Get(ctx, "users", 1, "salary"); row["salary"] != int64(9000) {
		t.Fatal("refused write changed the row")
	}
}

// TestTableKeyPolicy: TableKey seals every encrypted column with the table
// key; a user without it reads only plaintext columns.
func TestTableKeyPolicy(t *testing.T) {
	p := policy.Policy{Tables: []policy.Table{{
		Name: "patients", RowKey: "id", TableKey: true,
		Columns: []policy.Column{{Name: "name", Encrypted: true, Index: "name_idx"}, {Name: "diagnosis", Encrypted: true}, {Name: "ward"}},
	}}}
	r := keyring.New()
	if _, err := r.Rotate(codec.TablePurpose("patients")); err != nil {
		t.Fatal(err)
	}
	db := sqlDB(t)
	d := newDB(t, db, p, r)
	if _, err := d.Insert(ctx, "patients", policy.Row{"id": "p1", "name": "Alice", "diagnosis": "flu", "ward": "B"}); err != nil {
		t.Fatal(err)
	}
	if rows, err := d.FindBy(ctx, "patients", "name", "Alice"); err != nil || len(rows) != 1 || rows[0]["diagnosis"] != "flu" {
		t.Fatalf("FindBy: %v %v", rows, err)
	}
	visitor := newDB(t, db, p, keyring.New())
	if row, err := visitor.Get(ctx, "patients", "p1", "ward"); err != nil || row["ward"] != "B" {
		t.Fatalf("plaintext column: %v %v", row, err)
	}
	if _, err := visitor.Get(ctx, "patients", "p1", "name"); !errors.Is(err, policy.ErrNoAccess) {
		t.Fatalf("encrypted column without the table key: %v", err)
	}
}

// TestFullStack: policy over aeadvfs, so the file is encrypted and each
// column is encrypted again with its own key.
func TestFullStack(t *testing.T) {
	r := adminKeyring(t)
	if _, err := r.Rotate("file:app"); err != nil {
		t.Fatal(err)
	}
	if err := aeadvfs.Register("policy-full-stack", r, "file:app"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "app.db")
	db, err := aeadvfs.Open(path, "policy-full-stack", func(c *sqlite3.Conn) error { return c.Exec(`PRAGMA journal_mode=WAL`) })
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	d := newDB(t, db, usersPolicy, r)
	if _, err := d.Insert(ctx, "users", policy.Row{"id": 1, "email": "alice@example.com", "salary": 9000}); err != nil {
		t.Fatal(err)
	}
	if rows, err := d.FindBy(ctx, "users", "email", "alice@example.com"); err != nil || len(rows) != 1 || rows[0]["salary"] != int64(9000) {
		t.Fatalf("full stack: %v %v", rows, err)
	}
}
