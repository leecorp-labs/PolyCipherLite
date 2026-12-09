package api_test

import (
	"bytes"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"github.com/leecorp-labs/PolyCipherLite/policy"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/api"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/audit"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/auth"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/state"
	"github.com/leecorp-labs/PolyCipherLite/server/locales"
	"github.com/ncruces/go-sqlite3/driver"
)

var ordersPolicy = policy.Policy{Namespace: "sales", Tables: []policy.Table{
	{Name: "orders", RowKey: "id", Columns: []policy.Column{{Name: "total", Encrypted: true}, {Name: "note"}}},
}}

// salesWorld: an instance with the default database (users) and "sales"
// (orders). erin: sales.orders:write and the console, with the orders key;
// frank: users:read only.
func salesWorld(t *testing.T) *world {
	t.Helper()
	server := keyring.New(keyring.WithArgon2Params(cost))
	for _, p := range []string{serverkeys.PepperPurpose, "column:sales.orders.total"} {
		if _, err := server.Rotate(p); err != nil {
			t.Fatal(err)
		}
	}
	pepper, _ := serverkeys.Pepper(server)
	gkey, _ := serverkeys.GrantsKey(server)
	dir := t.TempDir()
	add := func(name string, purposes []string, tables map[string]string, console bool) {
		u, _ := server.Share(purposes, keyring.WithPepper(pepper), keyring.WithArgon2Params(cost))
		sealed, _ := u.SealWithPassphrase([]byte(name + " pass"))
		g, _ := serverkeys.SealGrants(gkey, serverkeys.Grants{User: name, Tables: tables, SQL: console})
		_ = os.WriteFile(filepath.Join(dir, name+".keyring"), sealed, 0o600)
		_ = os.WriteFile(filepath.Join(dir, name+".grants"), g, 0o600)
	}
	add("erin", []string{"column:sales.orders.total"}, map[string]string{"sales.orders": "write"}, true)
	add("frank", nil, map[string]string{"users": "read"}, false)

	open := func(name string, p policy.Policy) (rw, ro *sql.DB) {
		path := "file:" + filepath.Join(t.TempDir(), name+".db")
		w, err := driver.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		r, _ := driver.Open(path)
		t.Cleanup(func() { _ = w.Close(); _ = r.Close() })
		d, _ := policy.New(w, p, server)
		if err := d.CreateTables(t.Context()); err != nil {
			t.Fatal(err)
		}
		return w, r
	}
	mainRW, mainRO := open("main", tablesPolicy)
	salesRW, salesRO := open("sales", ordersPolicy)
	log := &bytes.Buffer{}
	svc := newAuth(t, auth.Config{UsersDir: dir, Pepper: pepper, GrantsKey: gkey, TTL: 15 * time.Minute, Cost: &cost, Audit: audit.New(log)})
	rt := &state.Runtime{Auth: svc, DB: mainRW, ReadDB: mainRO, Policy: tablesPolicy,
		More: map[string]*state.Database{"sales": {Name: "sales", DB: salesRW, ReadDB: salesRO, Policy: ordersPolicy}}}
	texts, _ := locales.Load()
	h := api.New(api.Options{Texts: texts, Lang: "en", Audit: audit.New(log), LoginPlaintext: true, Current: func() *state.Runtime { return rt }})
	return &world{h: h, log: log}
}

// TestManyDatabasesAPI (ARCHITECTURE D30): rows and the console per database,
// grants as "<db>.<table>", and an unknown database.
func TestManyDatabasesAPI(t *testing.T) {
	w := salesWorld(t)
	erin := w.login(t, "erin")
	w.expect(t, call{method: "POST", path: "/v1/db/sales/tables/orders/rows", token: erin, body: `{"id":"o1","total":42,"note":"n"}`}, 201, "")
	res := w.expect(t, call{method: "GET", path: "/v1/db/sales/tables/orders/rows/o1", token: erin}, 200, "")
	if fmt.Sprint(res["total"]) != "42" {
		t.Fatalf("row: %v", res)
	}
	res = w.expect(t, call{method: "POST", path: "/v1/db/sales/sql", token: erin, body: query("SELECT id, total FROM orders")}, 200, "")
	if fmt.Sprint(res["rows"]) != "[[o1 42]]" {
		t.Fatalf("console: %v", res)
	}
	w.expect(t, call{method: "GET", path: "/v1/tables/orders/rows/o1", token: erin}, 404, "unknown_table")
	w.expect(t, call{method: "GET", path: "/v1/db/none/tables/orders/rows/o1", token: erin}, 404, "unknown_database")
	res = w.expect(t, call{method: "GET", path: "/v1/session", token: erin}, 200, "")
	if fmt.Sprint(res["databases"]) != "[map[default:false name:sales tables:map[orders:write]]]" {
		t.Fatalf("session databases: %v", res["databases"])
	}

	frank := w.login(t, "frank")
	w.expect(t, call{method: "GET", path: "/v1/db/sales/tables/orders/rows/o1", token: frank}, 403, "forbidden")
	// /v1/db/main is the default database: the role passes, the keys do not.
	w.expect(t, call{method: "GET", path: "/v1/db/main/tables/users/rows/x", token: frank}, 403, "no_key")
	if !strings.Contains(w.log.String(), `"detail":"sales.orders"`) {
		t.Errorf("audit lacks the database: %s", w.log)
	}
}
