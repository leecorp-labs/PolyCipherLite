package api_test

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/codec"
	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"github.com/leecorp-labs/PolyCipherLite/policy"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/api"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/audit"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/auth"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/queries"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/state"
	"github.com/leecorp-labs/PolyCipherLite/server/locales"
	"github.com/ncruces/go-sqlite3/driver"
)

// queryWorld: users (email indexed, salary) with two rows.
//   - quinn: query administrator, users:write, email and salary keys
//   - rita: may run by_email, email key only, no table role
//   - sam: no grants
func queryWorld(t *testing.T) *world {
	t.Helper()
	server := keyring.New(keyring.WithArgon2Params(cost))
	for _, p := range []string{serverkeys.PepperPurpose, codec.Purpose("users", "email"), codec.Purpose("users", "salary")} {
		if _, err := server.Rotate(p); err != nil {
			t.Fatal(err)
		}
	}
	pepper, _ := serverkeys.Pepper(server)
	gkey, _ := serverkeys.GrantsKey(server)
	dir := t.TempDir()
	add := func(g serverkeys.Grants, purposes ...string) {
		u, _ := server.Share(purposes, keyring.WithPepper(pepper), keyring.WithArgon2Params(cost))
		sealed, _ := u.SealWithPassphrase([]byte(g.User + " pass"))
		data, _ := serverkeys.SealGrants(gkey, g)
		_ = os.WriteFile(filepath.Join(dir, g.User+".keyring"), sealed, 0o600)
		_ = os.WriteFile(filepath.Join(dir, g.User+".grants"), data, 0o600)
	}
	add(serverkeys.Grants{User: "quinn", Tables: map[string]string{"users": "write"}, QueryAdmin: true},
		codec.Purpose("users", "email"), codec.Purpose("users", "salary"))
	add(serverkeys.Grants{User: "rita", Queries: []string{"by_email"}}, codec.Purpose("users", "email"))
	add(serverkeys.Grants{User: "sam"})

	path := "file:" + filepath.Join(t.TempDir(), "q.db")
	db, _ := driver.Open(path)
	ro, _ := driver.Open(path)
	t.Cleanup(func() { _ = db.Close(); _ = ro.Close() })
	d, _ := policy.New(db, tablesPolicy, server)
	if err := d.CreateTables(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := queries.Ensure(t.Context(), db); err != nil {
		t.Fatal(err)
	}
	log := &bytes.Buffer{}
	svc := newAuth(t, auth.Config{UsersDir: dir, Pepper: pepper, GrantsKey: gkey, TTL: 15 * time.Minute, Cost: &cost, Audit: audit.New(log)})
	rt := &state.Runtime{Auth: svc, DB: db, ReadDB: ro, Policy: tablesPolicy}
	texts, _ := locales.Load()
	w := &world{h: api.New(api.Options{Texts: texts, Lang: "en", Audit: audit.New(log), LoginPlaintext: true, Current: func() *state.Runtime { return rt }}), log: log}
	quinn := w.login(t, "quinn")
	for i, e := range []string{"ana@example.com", "bia@example.com"} {
		w.expect(t, call{method: "POST", path: "/v1/tables/users/rows", token: quinn,
			body: fmt.Sprintf(`{"id":"u%d","email":%q,"salary":%d,"nickname":"n%d"}`, i, e, 1000*(i+1), i)}, 201, "")
	}
	return w
}

const byEmail = `{"name":"by_email","description":"user by e-mail","sql":"SELECT id, email, salary, nickname FROM users WHERE email_idx = :email","index":{"email":"users.email"}}`

// TestNamedQueryLifecycle (ARCHITECTURE D33): the administrator creates a
// query; a user granted it runs it with values only, searching an
// encrypted column through its blind index; columns open with the
// caller's keys.
func TestNamedQueryLifecycle(t *testing.T) {
	w := queryWorld(t)
	quinn, rita := w.login(t, "quinn"), w.login(t, "rita")
	created := w.expect(t, call{method: "POST", path: "/v1/queries", token: quinn, body: byEmail}, 201, "")
	if created["created_by"] != "quinn" || fmt.Sprint(created["params"]) != "[map[index:users.email name:email]]" {
		t.Fatalf("created: %v", created)
	}
	w.expect(t, call{method: "POST", path: "/v1/queries", token: quinn, body: byEmail}, 409, "query_exists")

	res := w.expect(t, call{method: "POST", path: "/v1/queries/by_email/run", token: rita, body: `{"params":{"email":"bia@example.com"}}`}, 200, "")
	if fmt.Sprint(res["rows"]) != "[[u1 bia@example.com map[encrypted:true] n1]]" {
		t.Fatalf("rita's run: %v", res)
	}
	res = w.expect(t, call{method: "POST", path: "/v1/queries/by_email/run", token: quinn, body: `{"params":{"email":"ana@example.com"}}`}, 200, "")
	if fmt.Sprint(res["rows"]) != "[[u0 ana@example.com 1000 n0]]" {
		t.Fatalf("quinn's run: %v", res)
	}
	if sess := w.expect(t, call{method: "GET", path: "/v1/session", token: rita}, 200, ""); fmt.Sprint(sess["databases"]) != "[map[default:true name:main tables:map[]]]" {
		t.Fatalf("rita's databases (query grant only): %v", sess["databases"])
	}
	list := w.expect(t, call{method: "GET", path: "/v1/queries", token: rita}, 200, "")
	if fmt.Sprint(list["queries"]) == "[]" || strings.Contains(fmt.Sprint(list["queries"]), "SELECT") {
		t.Fatalf("rita's list (must hide the SQL): %v", list)
	}

}

// TestNamedQueryUpdateDelete: a changed query runs the new SQL; a deleted
// one is gone; the audit names the run, never the values.
func TestNamedQueryUpdateDelete(t *testing.T) {
	w := queryWorld(t)
	quinn, rita := w.login(t, "quinn"), w.login(t, "rita")
	w.expect(t, call{method: "POST", path: "/v1/queries", token: quinn, body: byEmail}, 201, "")
	w.expect(t, call{method: "POST", path: "/v1/queries/by_email/run", token: rita, body: `{"params":{"email":"bia@example.com"}}`}, 200, "")
	w.expect(t, call{method: "PUT", path: "/v1/queries/by_email", token: quinn,
		body: `{"sql":"SELECT id FROM users WHERE email_idx = :email","description":"ids only","index":{"email":"users.email"}}`}, 200, "")
	res := w.expect(t, call{method: "POST", path: "/v1/queries/by_email/run", token: rita, body: `{"params":{"email":"ana@example.com"}}`}, 200, "")
	if fmt.Sprint(res["rows"]) != "[[u0]]" {
		t.Fatalf("after update: %v", res)
	}
	w.expect(t, call{method: "DELETE", path: "/v1/queries/by_email", token: quinn}, 204, "")
	w.expect(t, call{method: "POST", path: "/v1/queries/by_email/run", token: rita, body: `{"params":{"email":"x"}}`}, 404, "unknown_query")
	if !strings.Contains(w.log.String(), `"event":"query.run"`) || strings.Contains(w.log.String(), "bia@example.com") {
		t.Errorf("audit must name the run, never the values: %s", w.log)
	}
}

// TestNamedQueryRefusals: only administrators write queries; the SQL must
// be one read-only statement over policy tables with :name parameters;
// runs need the grant and exactly the declared values.
func TestNamedQueryRefusals(t *testing.T) {
	w := queryWorld(t)
	quinn, rita, sam := w.login(t, "quinn"), w.login(t, "rita"), w.login(t, "sam")
	w.expect(t, call{method: "POST", path: "/v1/queries", token: rita, body: byEmail}, 403, "forbidden")
	for body, code := range map[string]string{
		`{"name":"w","sql":"DELETE FROM users"}`:                                                   "sql_denied",
		`{"name":"w","sql":"SELECT * FROM pcl_queries"}`:                                           "sql_denied",
		`{"name":"w","sql":"SELECT 1; SELECT 2"}`:                                                  "sql_multiple",
		`{"name":"w","sql":"SELECT id FROM users WHERE id = ?"}`:                                   "bad_query",
		`{"name":"w","sql":"SELECT id FROM users WHERE salary = :s","index":{"s":"users.salary"}}`: "bad_query",
		`{"name":"w","sql":"SELECT id FROM users","index":{"x":"users.email"}}`:                    "bad_query",
		`{"name":"Bad","sql":"SELECT 1"}`:                                                          "bad_query_name",
	} {
		w.expect(t, call{method: "POST", path: "/v1/queries", token: quinn, body: body}, 400, code)
	}
	w.expect(t, call{method: "POST", path: "/v1/queries", token: quinn, body: byEmail}, 201, "")
	w.expect(t, call{method: "POST", path: "/v1/queries/by_email/run", token: sam, body: `{"params":{"email":"x"}}`}, 403, "forbidden")
	w.expect(t, call{method: "POST", path: "/v1/queries/by_email/run", token: rita, body: `{"params":{}}`}, 400, "bad_params")
	w.expect(t, call{method: "POST", path: "/v1/queries/by_email/run", token: rita, body: `{"params":{"email":"x","extra":1}}`}, 400, "bad_params")
	w.expect(t, call{method: "DELETE", path: "/v1/queries/by_email", token: rita}, 403, "forbidden")
	w.expect(t, call{method: "GET", path: "/v1/queries/by_email", token: sam}, 403, "forbidden")
}

// TestListTables: the structure of the tables the session may use, with
// the key each user holds; nothing for a user without a role.
func TestListTables(t *testing.T) {
	w := queryWorld(t)
	quinn, rita := w.login(t, "quinn"), w.login(t, "rita")
	res := w.expect(t, call{method: "GET", path: "/v1/tables", token: quinn}, 200, "")
	want := "[map[columns:[map[kind:row_key name:id readable:true searchable:true] " +
		"map[index:email_idx kind:encrypted name:email readable:true searchable:true] " +
		"map[kind:encrypted name:salary readable:true searchable:false] " +
		"map[kind:plain name:nickname readable:true searchable:true]] grant:users name:users role:write]]"
	if got := fmt.Sprint(res["tables"]); got != want {
		t.Fatalf("quinn's tables: %s", got)
	}
	if res := w.expect(t, call{method: "GET", path: "/v1/tables", token: rita}, 200, ""); fmt.Sprint(res["tables"]) != "[]" {
		t.Fatalf("rita has no table role: %v", res["tables"])
	}
	w.expect(t, call{method: "GET", path: "/v1/db/none/tables", token: quinn}, 404, "unknown_database")
}
