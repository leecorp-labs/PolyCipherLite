package cli_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/aeadvfs"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"github.com/leecorp-labs/PolyCipherLite/policy"
)

const salaryPolicy = `{"Tables":[{"Name":"users","RowKey":"id","Columns":[{"Name":"salary","Encrypted":true}]}]}`

// fileKeyring opens the keyring file as the library would.
func (x *tool) fileKeyring(kr string) *keyring.Keyring {
	x.t.Helper()
	sealed, err := os.ReadFile(kr)
	if err != nil {
		x.t.Fatal(err)
	}
	r, err := keyring.OpenWithPassphrase(sealed, []byte(adminPass))
	if err != nil {
		x.t.Fatal(err)
	}
	return r
}

// salaries writes three users with a sealed salary and returns the policy file.
func (x *tool) salaries(kr, dbPath string) string {
	x.t.Helper()
	pol := x.path("policy.json")
	if err := os.WriteFile(pol, []byte(salaryPolicy), 0o600); err != nil {
		x.t.Fatal(err)
	}
	p, _ := policy.ParseJSON([]byte(salaryPolicy))
	db := x.openDB(kr, "file:app", dbPath)
	d, err := policy.New(db, p, x.fileKeyring(kr))
	if err != nil {
		x.t.Fatal(err)
	}
	ctx := context.Background()
	if err := d.CreateTables(ctx); err != nil {
		x.t.Fatal(err)
	}
	for _, id := range []string{"a", "b", "c"} {
		if _, err := d.Insert(ctx, "users", policy.Row{"id": id, "salary": int64(len(id))}); err != nil {
			x.t.Fatal(err)
		}
	}
	_ = db.Close()
	return pol
}

// TestRekeyAndRetire (ARCHITECTURE D26): old keys go only after rekey moved
// every page and value to the active keys; anchor roots never go.
func TestRekeyAndRetire(t *testing.T) {
	x := newTool(t)
	kr := x.adminKeyring("file:app", "column:users.salary")
	dbPath := x.path("app.db")
	pol := x.salaries(kr, dbPath)
	x.mustRun([]string{adminPass}, "keyring", "rotate", "--keyring", kr, "--purpose", "file:app")
	x.mustRun([]string{adminPass}, "keyring", "rotate", "--keyring", kr, "--purpose", "column:users.salary")
	retire := func(purpose, id string) (int, string) {
		code := x.run([]string{adminPass}, "keyring", "retire", "--keyring", kr, "--purpose", purpose, "--id", id,
			"--db", dbPath, "--policy", pol, "--db-purpose", "file:app")
		return code, x.err.String()
	}
	for purpose, want := range map[string]string{"file:app": "derives the anchor", "server:pepper": "proven unused", "column:users.salary": "sealed values still use"} {
		if code, msg := retire(purpose, "1"); code != 1 || !strings.Contains(msg, want) {
			t.Errorf("retire %s 1: exit %d %q", purpose, code, msg)
		}
	}
	x.mustRun([]string{adminPass}, "rekey", "--keyring", kr, "--purpose", "file:app", "--db", dbPath, "--policy", pol)
	if !strings.Contains(x.out.String(), "3 sealed values") {
		t.Fatalf("rekey output: %s", x.out.String())
	}
	if code, msg := retire("column:users.salary", "1"); code != 0 {
		t.Fatalf("retire salary 1: exit %d %q", code, msg)
	}
	if _, err := x.fileKeyring(kr).Lookup("column:users.salary", 1); !errors.Is(err, keyring.ErrUnknownKey) {
		t.Fatalf("retired key still in the file: %v", err)
	}
	x.mustRun([]string{adminPass}, "keyring", "rotate", "--keyring", kr, "--purpose", "file:app")
	if code, msg := retire("file:app", "2"); code != 1 || !strings.Contains(msg, "pages still use") {
		t.Errorf("retire file key in use: exit %d %q", code, msg)
	}
	x.mustRun([]string{adminPass}, "verify", "--keyring", kr, "--purpose", "file:app", "--db", dbPath)
	x.checkSalaries(kr, dbPath)
}

// checkSalaries reads the users back with the current keyring file.
func (x *tool) checkSalaries(kr, dbPath string) {
	x.t.Helper()
	p, _ := policy.ParseJSON([]byte(salaryPolicy))
	db := x.openDB(kr, "file:app", dbPath)
	d, err := policy.New(db, p, x.fileKeyring(kr))
	if err != nil {
		x.t.Fatal(err)
	}
	row, err := d.Get(context.Background(), "users", "b")
	if err != nil || row["salary"] != int64(1) {
		x.t.Fatalf("after retire: %v %v", row, err)
	}
	if _, err := aeadvfs.ComputeAnchor(context.Background(), db); err != nil {
		x.t.Fatal(err)
	}
}
