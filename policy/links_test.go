package policy_test

import (
	"database/sql"
	"errors"
	"path/filepath"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/codec"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"github.com/leecorp-labs/PolyCipherLite/policy"
	"github.com/ncruces/go-sqlite3/driver"
)

// clinic: visits point to patients by id (a SQL foreign key) and by a blind
// link (encrypted, with a blind index).
var clinic = policy.Policy{Tables: []policy.Table{
	{Name: "patients", RowKey: "id", AutoIncrement: true, Columns: []policy.Column{{Name: "name", Encrypted: true}}},
	{Name: "visits", RowKey: "id", Columns: []policy.Column{
		{Name: "patient_id", References: "patients"},
		{Name: "patient", Encrypted: true, Index: "patient_idx", References: "patients"},
		{Name: "note"},
	}},
}}

func clinicDB(t *testing.T) (*policy.DB, *sql.DB) {
	t.Helper()
	db, err := driver.Open("file:" + filepath.Join(t.TempDir(), "c.db") + "?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	r := keyring.New()
	for _, p := range []string{codec.Purpose("patients", "name"), codec.Purpose("visits", "patient")} {
		if _, err := r.Rotate(p); err != nil {
			t.Fatal(err)
		}
	}
	return newDB(t, db, clinic, r), db
}

// TestLinks (ARCHITECTURE D44): a References column accepts only row keys
// of the referenced table, plaintext or encrypted; a plaintext one is a SQL
// foreign key (joins, and deletes refused while referenced); an encrypted
// one hides the target and is searched by its blind index.
func TestLinks(t *testing.T) {
	d, db := clinicDB(t)
	ana, err := d.Insert(ctx, "patients", policy.Row{"name": "Ana"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Insert(ctx, "visits", policy.Row{"id": "v1", "patient_id": ana, "patient": ana, "note": "first"}); err != nil {
		t.Fatalf("valid links: %v", err)
	}
	for _, bad := range []policy.Row{
		{"id": "v2", "patient_id": int64(99)},
		{"id": "v3", "patient": int64(99)},
	} {
		if _, err := d.Insert(ctx, "visits", bad); !errors.Is(err, policy.ErrLinkTarget) {
			t.Errorf("insert %v: %v", bad, err)
		}
	}
	if err := d.Update(ctx, "visits", "v1", policy.Row{"patient": int64(99)}); !errors.Is(err, policy.ErrLinkTarget) {
		t.Errorf("update to a missing target: %v", err)
	}
	if _, err := d.Insert(ctx, "visits", policy.Row{"id": "v4", "note": "no patient yet"}); err != nil {
		t.Errorf("a link left empty: %v", err)
	}

	var name string
	if err := db.QueryRowContext(ctx, `SELECT p.id FROM visits v JOIN patients p ON p.id = v.patient_id WHERE v.id = 'v1'`).Scan(&name); err != nil || name != "1" {
		t.Errorf("join by the plaintext link: %q %v", name, err)
	}
	if err := d.Delete(ctx, "patients", ana); err == nil {
		t.Error("a referenced patient was deleted")
	}
	rows, err := d.FindBy(ctx, "visits", "patient", ana)
	if err != nil || len(rows) != 1 || rows[0]["note"] != "first" {
		t.Errorf("find by the blind link: %v %v", rows, err)
	}
	var raw []byte
	if err := db.QueryRowContext(ctx, `SELECT patient FROM visits WHERE id = 'v1'`).Scan(&raw); err != nil || len(raw) < 16 {
		t.Errorf("the blind link is stored sealed: %x %v", raw, err)
	}
}

func TestLinkValidation(t *testing.T) {
	p := policy.Policy{Tables: []policy.Table{{Name: "visits", RowKey: "id", Columns: []policy.Column{{Name: "patient_id", References: "patients"}}}}}
	if err := p.Validate(); !errors.Is(err, policy.ErrInvalidPolicy) {
		t.Fatalf("a link to a table outside the policy: %v", err)
	}
}
