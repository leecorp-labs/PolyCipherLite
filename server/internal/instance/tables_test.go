package instance_test

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/codec"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"github.com/leecorp-labs/PolyCipherLite/policy"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/instance"
)

var patients = policy.Table{Name: "patients", RowKey: "id", Columns: []policy.Column{
	{Name: "name", Encrypted: true, Index: "name_idx"}, {Name: "diagnosis", Encrypted: true}, {Name: "ward"},
}}

// TestAddTable (ARCHITECTURE D35, D37): a table created at run time, with
// no passphrase, gets its keys in the database, never in the keyring file,
// is usable at once and comes back with its keys when the instance opens
// again.
func TestAddTable(t *testing.T) {
	c := setup(t, "file:app", instance.PepperPurpose)
	inst, _, err := open(c)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	p, err := inst.AddTable(ctx, "", patients, "admin")
	if err != nil || len(p.Tables) != 1 {
		t.Fatalf("add: %v %v", p, err)
	}
	d, _ := policy.New(inst.DB(), p, inst.Keyring())
	if _, err := d.Insert(ctx, "patients", policy.Row{"id": "p1", "name": "Ana", "diagnosis": "flu", "ward": "3"}); err != nil {
		t.Fatalf("use the new table: %v", err)
	}
	_ = inst.Close()

	before, _ := os.ReadFile(c.KeyringFile)
	expectNoPurposes(t, before, codec.Purpose("patients", "name"), codec.Purpose("patients", "diagnosis"))
	again, _, err := open(c)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = again.Close() }()
	if len(again.Policy().Tables) != 1 || again.Policy().Tables[0].Name != "patients" {
		t.Fatalf("stored table lost on reopen: %+v", again.Policy())
	}
	d, _ = policy.New(again.DB(), again.Policy(), again.Keyring())
	if row, err := d.Get(ctx, "patients", "p1"); err != nil || row["diagnosis"] != "flu" {
		t.Fatalf("after reopen: %v %v", row, err)
	}
}

// TestAddTableRefusals: a name in use, a reserved or bad name and an
// unknown database change nothing.
func TestAddTableRefusals(t *testing.T) {
	inst, _, err := open(setup(t, "file:app", instance.PepperPurpose))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = inst.Close() }()
	ctx := context.Background()
	if _, err := inst.AddTable(ctx, "", patients, "admin"); err != nil {
		t.Fatal(err)
	}
	for name, table := range map[string]policy.Table{
		"twice":    patients,
		"reserved": {Name: "pcl_x", RowKey: "id"},
		"bad name": {Name: "Bad Name", RowKey: "id"},
	} {
		if _, err := inst.AddTable(ctx, "", table, "admin"); !errors.Is(err, policy.ErrInvalidPolicy) && !errors.Is(err, instance.ErrTableExists) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := inst.AddTable(ctx, "none", patients, "admin"); !errors.Is(err, instance.ErrUnknownDatabase) {
		t.Errorf("unknown database: %v", err)
	}
}

// expectNoPurposes fails if the sealed keyring file holds any purpose.
func expectNoPurposes(t *testing.T, sealed []byte, purposes ...string) {
	t.Helper()
	r, err := keyring.OpenWithPassphrase(sealed, []byte(pass))
	if err != nil {
		t.Fatal(err)
	}
	for _, purpose := range purposes {
		if _, err := r.ActiveID(purpose); err == nil {
			t.Errorf("keyring file holds %s: table keys belong in the database", purpose)
		}
	}
}
