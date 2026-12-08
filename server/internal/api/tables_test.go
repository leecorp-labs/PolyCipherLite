package api_test

import (
	"bytes"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/codec"
	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"github.com/leecorp-labs/PolyCipherLite/policy"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/api"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/audit"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/auth"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/state"
	"github.com/leecorp-labs/PolyCipherLite/server/locales"
	"github.com/ncruces/go-sqlite3"
	"github.com/ncruces/go-sqlite3/driver"
)

var tablesPolicy = policy.Policy{Tables: []policy.Table{
	{Name: "users", RowKey: "id", Columns: []policy.Column{
		{Name: "email", Encrypted: true, Index: "email_idx"},
		{Name: "salary", Encrypted: true},
		{Name: "nickname"},
	}},
	{Name: "notes", RowKey: "id", AutoIncrement: true, Columns: []policy.Column{{Name: "body", Encrypted: true}}},
}}

// world is a server with users:
//   - alice: users:write with the email key only; notes:read without keys
//   - bob:   users:read with the email and salary keys
//   - carol: notes:delete with the notes key
//   - dana:  users:read and the SQL console, with the email key only
type world struct {
	h   http.Handler
	log *bytes.Buffer
}

// newWorld builds the world; strikeLimit (optional) blocks users after that
// many improper accesses, and the auth service audits to the same log.
func newWorld(t *testing.T, strikeLimit ...int) *world {
	t.Helper()
	server := keyring.New(keyring.WithArgon2Params(cost))
	for _, p := range []string{serverkeys.PepperPurpose, codec.Purpose("users", "email"), codec.Purpose("users", "salary"), codec.Purpose("notes", "body")} {
		if _, err := server.Rotate(p); err != nil {
			t.Fatal(err)
		}
	}
	pepper, _ := serverkeys.Pepper(server)
	gkey, _ := serverkeys.GrantsKey(server)
	dir := t.TempDir()
	addUser := func(name string, purposes []string, tables map[string]string, console ...bool) {
		u, err := server.Share(purposes, keyring.WithPepper(pepper), keyring.WithArgon2Params(cost))
		if err != nil {
			t.Fatal(err)
		}
		sealed, _ := u.SealWithPassphrase([]byte(name + " pass"))
		g, _ := serverkeys.SealGrants(gkey, serverkeys.Grants{User: name, Tables: tables, SQL: len(console) > 0})
		_ = os.WriteFile(filepath.Join(dir, name+".keyring"), sealed, 0o600)
		_ = os.WriteFile(filepath.Join(dir, name+".grants"), g, 0o600)
	}
	addUser("alice", []string{codec.Purpose("users", "email")}, map[string]string{"users": "write", "notes": "read"})
	addUser("bob", []string{codec.Purpose("users", "email"), codec.Purpose("users", "salary")}, map[string]string{"users": "read"})
	addUser("carol", []string{codec.Purpose("notes", "body")}, map[string]string{"notes": "delete"})
	addUser("dana", []string{codec.Purpose("users", "email")}, map[string]string{"users": "read"}, true)

	path := "file:" + filepath.Join(t.TempDir(), "app.db")
	db, err := driver.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ro, err := driver.Open(path, func(c *sqlite3.Conn) error { return c.Exec(`PRAGMA query_only=ON`) })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ro.Close() })
	d, _ := policy.New(db, tablesPolicy, server)
	if err := d.CreateTables(t.Context()); err != nil {
		t.Fatal(err)
	}
	log := &bytes.Buffer{}
	cfg := auth.Config{UsersDir: dir, Pepper: pepper, GrantsKey: gkey, TTL: 15 * time.Minute, Cost: &cost, Audit: audit.New(log)}
	if len(strikeLimit) > 0 {
		cfg.StrikeLimit = strikeLimit[0]
	}
	svc := newAuth(t, cfg)
	texts, _ := locales.Load()
	rt := &state.Runtime{Auth: svc, DB: db, ReadDB: ro, Policy: tablesPolicy}
	h := api.New(api.Options{Texts: texts, Lang: "en", Audit: audit.New(log), Current: func() *state.Runtime { return rt }, LoginPlaintext: true})
	return &world{h: h, log: log}
}

func (w *world) login(t *testing.T, user string) string {
	t.Helper()
	code, body := send(w.h, call{method: "POST", path: "/v1/login", body: exchangeBody(t, w.h, user, user, user+" pass")})
	if code != 200 {
		t.Fatalf("login %s: %d %v", user, code, body)
	}
	return body["token"].(string)
}

func (w *world) expect(t *testing.T, c call, wantStatus int, wantCode string) map[string]any {
	t.Helper()
	code, body := send(w.h, c)
	if got, _ := errorOf(body); code != wantStatus || got != wantCode {
		t.Fatalf("%s %s: %d %v; want %d %q", c.method, c.path, code, body, wantStatus, wantCode)
	}
	return body
}

// TestRolesAndKeysTogether: the grant decides what may be done on a table,
// the keyring decides which columns can be decrypted.
func TestRolesAndKeysTogether(t *testing.T) {
	w := newWorld(t)
	alice, bob := w.login(t, "alice"), w.login(t, "bob")

	w.expect(t, call{method: "POST", path: "/v1/tables/users/rows", token: alice,
		body: `{"id":"u1","email":"ana@example.com","nickname":"ana"}`}, 201, "")
	w.expect(t, call{method: "POST", path: "/v1/tables/users/rows", token: alice,
		body: `{"id":"u2","salary":1000}`}, 403, "no_key")
	got := w.expect(t, call{method: "GET", path: "/v1/tables/users/rows/u1?columns=email,nickname", token: alice}, 200, "")
	if got["email"] != "ana@example.com" || got["nickname"] != "ana" {
		t.Fatalf("row = %v", got)
	}
	w.expect(t, call{method: "GET", path: "/v1/tables/users/rows/u1", token: alice}, 403, "no_key")
	w.expect(t, call{method: "DELETE", path: "/v1/tables/users/rows/u1", token: alice}, 403, "forbidden")
	w.expect(t, call{method: "POST", path: "/v1/tables/notes/rows", token: alice, body: `{}`}, 403, "forbidden")

	w.expect(t, call{method: "GET", path: "/v1/tables/users/rows/u1", token: bob}, 200, "")
	w.expect(t, call{method: "PATCH", path: "/v1/tables/users/rows/u1", token: bob, body: `{"nickname":"x"}`}, 403, "forbidden")
	w.expect(t, call{method: "PATCH", path: "/v1/tables/users/rows/u1", token: alice, body: `{"nickname":"anne"}`}, 204, "")
	if got := w.expect(t, call{method: "GET", path: "/v1/tables/users/rows/u1?columns=nickname", token: bob}, 200, ""); got["nickname"] != "anne" {
		t.Fatalf("update not visible: %v", got)
	}
	if !bytes.Contains(w.log.Bytes(), []byte(`"event":"data.delete"`)) || !bytes.Contains(w.log.Bytes(), []byte(`not granted`)) {
		t.Fatalf("refusal not audited: %s", w.log)
	}
}

func TestFindWithPaging(t *testing.T) {
	w := newWorld(t)
	alice := w.login(t, "alice")
	for i := range 3 {
		w.expect(t, call{method: "POST", path: "/v1/tables/users/rows", token: alice,
			body: fmt.Sprintf(`{"id":"u%d","email":"same@example.com","nickname":"n%d"}`, i, i)}, 201, "")
	}
	first := w.expect(t, call{method: "POST", path: "/v1/tables/users/find", token: alice,
		body: `{"column":"email","value":"same@example.com","columns":["nickname"],"limit":2}`}, 200, "")
	items, _ := first["items"].([]any)
	next, _ := first["next"].(string)
	if len(items) != 2 || next == "" {
		t.Fatalf("first page: %v", first)
	}
	second := w.expect(t, call{method: "POST", path: "/v1/tables/users/find", token: alice,
		body: fmt.Sprintf(`{"column":"email","value":"same@example.com","columns":["nickname"],"limit":2,"cursor":%q}`, next)}, 200, "")
	if items, _ := second["items"].([]any); len(items) != 1 || second["next"] != nil {
		t.Fatalf("second page: %v", second)
	}
	w.expect(t, call{method: "POST", path: "/v1/tables/users/find", token: alice,
		body: `{"column":"salary","value":1}`}, 403, "no_key")
	w.expect(t, call{method: "POST", path: "/v1/tables/users/find", token: alice,
		body: `{"column":"email","value":{"nested":1}}`}, 400, "bad_value")
}

func TestAutoIncrementTable(t *testing.T) {
	w := newWorld(t)
	carol := w.login(t, "carol")
	created := w.expect(t, call{method: "POST", path: "/v1/tables/notes/rows", token: carol, body: `{"body":"first note"}`}, 201, "")
	if created["id"] != float64(1) {
		t.Fatalf("assigned key = %v", created)
	}
	if got := w.expect(t, call{method: "GET", path: "/v1/tables/notes/rows/1", token: carol}, 200, ""); got["body"] != "first note" {
		t.Fatalf("row = %v", got)
	}
	w.expect(t, call{method: "GET", path: "/v1/tables/notes/rows/x", token: carol}, 400, "bad_value")
	w.expect(t, call{method: "DELETE", path: "/v1/tables/notes/rows/1", token: carol}, 204, "")
	w.expect(t, call{method: "GET", path: "/v1/tables/notes/rows/1", token: carol}, 404, "not_found")
}

func TestTableRequestErrors(t *testing.T) {
	w := newWorld(t)
	alice := w.login(t, "alice")
	w.expect(t, call{method: "GET", path: "/v1/tables/users/rows/u1"}, 401, "unauthorized")
	w.expect(t, call{method: "GET", path: "/v1/tables/ghost/rows/1", token: alice}, 404, "unknown_table")
	w.expect(t, call{method: "GET", path: "/v1/tables/users/rows/none?columns=nickname", token: alice}, 404, "not_found")
	w.expect(t, call{method: "POST", path: "/v1/tables/users/rows", token: alice, body: `{"id":"u9","extra":1}`}, 400, "unknown_column")
	w.expect(t, call{method: "POST", path: "/v1/tables/users/rows", token: alice, body: `{"nickname":"no key"}`}, 400, "no_row_key")
	w.expect(t, call{method: "PUT", path: "/v1/tables/users/rows/u1", token: alice}, 405, "method_not_allowed")
}

func newAuth(t *testing.T, cfg auth.Config) *auth.Service {
	t.Helper()
	svc, err := auth.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	return svc
}
