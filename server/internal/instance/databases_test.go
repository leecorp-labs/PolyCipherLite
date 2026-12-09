package instance_test

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/instance"
)

const salesPolicy = `{"Tables":[{"Name":"orders","RowKey":"id","Columns":[{"Name":"total","Encrypted":true}]}]}`

func withSales(t *testing.T) instance.Config {
	t.Helper()
	c := setup(t, "file:app", "file:sales", "column:sales.orders.total", instance.PepperPurpose)
	dir := filepath.Dir(c.DBPath)
	write(t, filepath.Join(dir, "sales.policy.json"), []byte(salesPolicy))
	c.Databases = []instance.DatabaseConfig{{Name: "sales", Path: filepath.Join(dir, "sales.db"), Purpose: "file:sales",
		Policy: filepath.Join(dir, "sales.policy.json")}}
	return c
}

// TestManyDatabases (ARCHITECTURE D30): the other databases open with their own
// file purpose, and their policy gets the namespace of their name.
func TestManyDatabases(t *testing.T) {
	inst, _, err := open(withSales(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = inst.Close() }()
	sales := inst.Databases()["sales"]
	if sales == nil || sales.Policy.Namespace != "sales" || inst.MainName() != "main" {
		t.Fatalf("databases: %+v main %q", sales, inst.MainName())
	}
	if _, err := sales.DB.Exec(`INSERT INTO orders (id) VALUES ('o1')`); err != nil {
		t.Fatalf("sales tables not created: %v", err)
	}
}

func TestDatabasesRefused(t *testing.T) {
	for name, change := range map[string]func(*instance.Config){
		"repeated purpose": func(c *instance.Config) { c.Databases[0].Purpose = "file:app" },
		"repeated path":    func(c *instance.Config) { c.Databases[0].Path = c.DBPath },
		"repeated name":    func(c *instance.Config) { c.Databases[0].Name = "main" },
		"bad name":         func(c *instance.Config) { c.Databases[0].Name = "Sales!" },
	} {
		t.Run(name, func(t *testing.T) {
			c := withSales(t)
			change(&c)
			if _, _, err := open(c); !errors.Is(err, instance.ErrDatabases) {
				t.Fatalf("accepted: %v", err)
			}
		})
	}
	c := withSales(t)
	write(t, c.Databases[0].Policy, []byte(`{"Namespace":"other","Tables":[]}`))
	if _, _, err := open(c); !errors.Is(err, instance.ErrPolicyFile) {
		t.Fatalf("foreign namespace accepted: %v", err)
	}
}

func TestLoadDatabases(t *testing.T) {
	path := filepath.Join(t.TempDir(), "databases.json")
	write(t, path, []byte(`{"Databases":[{"Name":"sales","Path":"/data/sales.db","Purpose":"file:sales"}]}`))
	got, err := instance.LoadDatabases(path)
	if err != nil || len(got) != 1 || got[0].Name != "sales" {
		t.Fatalf("%+v %v", got, err)
	}
	write(t, path, []byte(`{"Databases":[{"Name":"x","Unknown":1}]}`))
	if _, err := instance.LoadDatabases(path); !errors.Is(err, instance.ErrDatabases) {
		t.Fatalf("unknown field: %v", err)
	}
}
