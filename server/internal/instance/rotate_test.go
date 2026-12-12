package instance_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/codec"
	"github.com/leecorp-labs/PolyCipherLite/policy"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/instance"
)

// TestRotateTable (ARCHITECTURE D38): a run-time table gets new keys, its
// values move to them, and both survive a restart.
func TestRotateTable(t *testing.T) {
	c := setup(t, "file:app", instance.PepperPurpose)
	inst, _, err := open(c)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	d := addPatients(t, inst, "p1", "p2")
	checkDue(t, inst, time.Now(), 0)
	checkDue(t, inst, time.Now().Add(2*time.Hour), 1)
	r, err := inst.RotateTable(ctx, "", "patients", "admin")
	if err != nil || len(r.Purposes) != 2 {
		t.Fatalf("rotate: %+v %v", r, err)
	}
	if _, err := d.Reencrypt(ctx); err != nil {
		t.Fatal(err)
	}
	usage, _ := d.KeyUsage(ctx)
	if diag := usage[codec.Purpose("patients", "diagnosis")]; diag[1] != 0 || diag[2] != 2 {
		t.Fatalf("values not moved to key 2: %v", diag)
	}
	checkDue(t, inst, time.Now().Add(30*time.Minute), 0)
	_ = inst.Close()
	checkReopened(t, c)
}

// checkReopened opens the instance again: key 2 is active and opens p2.
func checkReopened(t *testing.T, c instance.Config) {
	t.Helper()
	again, _, err := open(c)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = again.Close() }()
	if id, err := again.Keyring().ActiveID(codec.Purpose("patients", "diagnosis")); err != nil || id != 2 {
		t.Fatalf("new key lost on reopen: %d %v", id, err)
	}
	d, _ := policy.New(again.DB(), again.Policy(), again.Keyring())
	if row, err := d.Get(context.Background(), "patients", "p2"); err != nil || row["diagnosis"] != "flu" {
		t.Fatalf("after reopen: %v %v", row, err)
	}
}

// addPatients creates the patients table and inserts rows with ids.
func addPatients(t *testing.T, inst *instance.Instance, ids ...string) *policy.DB {
	t.Helper()
	ctx := context.Background()
	p, err := inst.AddTable(ctx, "", patients, "admin")
	if err != nil {
		t.Fatal(err)
	}
	d, _ := policy.New(inst.DB(), p, inst.Keyring())
	for _, id := range ids {
		if _, err := d.Insert(ctx, "patients", policy.Row{"id": id, "name": "Ana", "diagnosis": "flu"}); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

// checkDue fails unless want tables are due for a one-hour rotation at now.
func checkDue(t *testing.T, inst *instance.Instance, now time.Time, want int) {
	t.Helper()
	if due := inst.DueRotations(time.Hour, now); len(due) != want {
		t.Fatalf("due at %s: %+v; want %d", now, due, want)
	}
}

// TestRotateTableRefusals: unknown tables, tables without encrypted columns
// and tables whose keys are in the keyring file are refused.
func TestRotateTableRefusals(t *testing.T) {
	c := setup(t, "file:app", instance.PepperPurpose, codec.Purpose("users", "email"))
	c.PolicyFile = filepath.Join(filepath.Dir(c.DBPath), "policy.json")
	write(t, c.PolicyFile, []byte(`{"Tables":[{"Name":"users","RowKey":"id","Columns":[{"Name":"email","Encrypted":true}]}]}`))
	inst, _, err := open(c)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = inst.Close() }()
	ctx := context.Background()
	if _, err := inst.AddTable(ctx, "", policy.Table{Name: "plain", RowKey: "id", Columns: []policy.Column{{Name: "x"}}}, "admin"); err != nil {
		t.Fatal(err)
	}
	for table, want := range map[string]error{"users": instance.ErrKeysInFile, "plain": instance.ErrNoEncrypted, "ghost": instance.ErrUnknownTable} {
		if _, err := inst.RotateTable(ctx, "", table, "admin"); !errors.Is(err, want) {
			t.Errorf("%s: %v", table, err)
		}
	}
	if _, err := inst.RotateTable(ctx, "none", "users", "admin"); !errors.Is(err, instance.ErrUnknownDatabase) {
		t.Errorf("unknown database: %v", err)
	}
	if due := inst.DueRotations(time.Nanosecond, time.Now().Add(time.Hour)); len(due) != 0 {
		t.Errorf("file keys due: %+v", due)
	}
}
