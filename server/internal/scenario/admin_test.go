package scenario_test

import (
	"encoding/base64"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"
	"github.com/leecorp-labs/PolyCipherLite/internal/unsealx"
)

const patientsTable = `"name":"patients","row_key":"id","columns":[{"name":"name","encrypted":true,"index":"name_idx"},{"name":"diagnosis","encrypted":true},{"name":"ward"}]`

// sealedSecret seals pass for a one-time key of /v1/admin/start, bound to op.
func (s *site) sealedSecret(t *testing.T, token, op, pass string) string {
	t.Helper()
	start := s.expect(t, req{"POST", "/v1/admin/start", token, ""}, 200, "")
	pub, _ := base64.StdEncoding.DecodeString(start["public_key"].(string))
	m, err := unsealx.SealFor(pub, start["id"].(string), unsealx.AdminInfo, op, []byte(pass))
	if err != nil {
		t.Fatal(err)
	}
	b := base64.StdEncoding.EncodeToString
	return fmt.Sprintf(`{"sealed":{"id":%q,"public_key":%q,"nonce":%q,"ciphertext":%q}}`, m.ID, b(m.PublicKey), b(m.Nonce), b(m.Ciphertext))
}

// TestAdministrationThroughTheAPI (ARCHITECTURE D35, D36, D37): an
// administrator creates a table with no passphrase and can use it at once;
// creates a user who may open one column; later gives the user the whole
// table without the user's passphrase; the table and its keys stay after a
// restart; nobody else may administer, and no route names a key.
func TestAdministrationThroughTheAPI(t *testing.T) {
	s := seeded(t)
	s.addUser(t, "boss", "users:email", "users:read,admin")
	boss, alice := s.login(t, "boss"), s.login(t, "alice")

	s.expect(t, req{"POST", "/v1/tables", alice, `{` + patientsTable + `}`}, 403, "forbidden")
	s.expect(t, req{"POST", "/v1/tables", boss, `{` + patientsTable + `}`}, 201, "")
	s.expect(t, req{"POST", "/v1/tables", boss, `{` + patientsTable + `}`}, 400, "bad_table")
	s.expect(t, req{"POST", "/v1/tables/patients/rows", boss, `{"id":"p0","name":"Bia","diagnosis":"cold","ward":"1"}`}, 201, "") // the creator holds the keys at once
	s.expect(t, req{"GET", "/v1/keys", boss, ""}, 404, "not_found")

	nurse := `{"name":"nurse","decrypt":["patients:name"],"tables":{"patients":"write"},"passphrase":` +
		s.sealedSecret(t, boss, "user:nurse", "nurse passphrase 0001") + `}`
	s.expect(t, req{"POST", "/v1/users", alice, nurse}, 403, "forbidden")
	s.expect(t, req{"POST", "/v1/users", boss, nurse}, 201, "")
	s.expect(t, req{"POST", "/v1/users", boss, nurse}, 400, "bad_secret") // each exchange works once
	s.expect(t, req{"POST", "/v1/users", boss, `{"name":"weak","passphrase":{"passphrase":"short"}}`}, 400, "weak_passphrase")
	for _, d := range []string{"patients:ward", "patients:nope", "server", "nowhere"} {
		s.expect(t, req{"POST", "/v1/users", boss, `{"name":"thief","decrypt":["` + d + `"],"passphrase":{"passphrase":"thief passphrase 01"}}`}, 400, "unknown_table")
	}

	n := s.login(t, "nurse")
	s.expect(t, req{"POST", "/v1/tables/patients/rows", n, `{"id":"p1","name":"Ana","diagnosis":"flu","ward":"3"}`}, 403, "no_key")
	s.expect(t, req{"POST", "/v1/tables/patients/rows", n, `{"id":"p1","name":"Ana","ward":"3"}`}, 201, "")
	s.expect(t, req{"POST", "/v1/sql", n, `{"query":"SELECT 1"}`}, 403, "forbidden")
	s.expect(t, req{"PUT", "/v1/users/nurse", boss, `{"tables":{"patients":"write"},"decrypt":["patients"],"sql":true}`}, 200, "")
	s.expect(t, req{"GET", "/v1/session", n, ""}, 401, "unauthorized") // grants changed: sessions ended
	n = s.login(t, "nurse")
	s.expect(t, req{"PATCH", "/v1/tables/patients/rows/p1", n, `{"diagnosis":"flu"}`}, 204, "") // new keys, no passphrase of hers needed
	if out := s.expect(t, req{"POST", "/v1/sql", n, `{"query":"SELECT id, name FROM patients ORDER BY id"}`}, 200, ""); fmt.Sprint(out["rows"]) != "[[p0 Bia] [p1 Ana]]" {
		t.Fatalf("nurse's console: %v", out)
	}
	if list := s.expect(t, req{"GET", "/v1/users", boss, ""}, 200, ""); !strings.Contains(fmt.Sprint(list["users"]), "name:nurse") {
		t.Fatalf("users: %v", list)
	}
	s.expect(t, req{"POST", "/v1/users/nurse/unblock", boss, ""}, 409, "not_blocked")
	s.expect(t, req{"PUT", "/v1/users/ghost", boss, `{"tables":{}}`}, 404, "unknown_user")
	if routes := s.expect(t, req{"GET", "/v1/routes", n, ""}, 200, ""); !strings.Contains(fmt.Sprint(routes["routes"]), "/v1/users") ||
		strings.Contains(fmt.Sprint(routes["routes"]), "/v1/keys") {
		t.Fatalf("routes: %v", routes)
	}
	s.close()
	if err := s.start(t); err != nil {
		t.Fatal(err)
	}
	n = s.login(t, "nurse")
	if out := s.expect(t, req{"GET", "/v1/tables/patients/rows/p1?columns=diagnosis", n, ""}, 200, ""); out["diagnosis"] != "flu" {
		t.Fatalf("after restart: %v", out)
	}
}

// TestTablesGrant (D37): the "tables" grant creates tables without being an
// administrator; the creator gets the delete role and the keys of its own
// table only.
func TestTablesGrant(t *testing.T) {
	s := seeded(t)
	s.addUser(t, "clerk", "users:email", "users:read,tables")
	c := s.login(t, "clerk")
	s.expect(t, req{"POST", "/v1/tables", c, `{` + patientsTable + `}`}, 201, "")
	s.expect(t, req{"POST", "/v1/tables/patients/rows", c, `{"id":"p1","name":"Ana","diagnosis":"flu","ward":"3"}`}, 201, "")
	s.expect(t, req{"DELETE", "/v1/tables/patients/rows/p1", c, ""}, 204, "")
	s.expect(t, req{"GET", "/v1/tables/users/rows/u1?columns=salary", c, ""}, 403, "no_key")
	s.expect(t, req{"GET", "/v1/users", c, ""}, 403, "forbidden")
	out := s.expect(t, req{"GET", "/v1/session", c, ""}, 200, "")
	if out["create_tables"] != true || fmt.Sprint(out["decrypt"]) != "[users:email patients]" {
		t.Fatalf("session: %v", out)
	}
}

// TestEnvelopeTampering (D37): an envelope copied from another user or
// altered refuses the login.
func TestEnvelopeTampering(t *testing.T) {
	s := seeded(t)
	s.addUser(t, "bob", "users:email", "users:read")
	alice, _ := serverkeys.EnvelopeFile(s.users, "alice")
	bob, _ := serverkeys.EnvelopeFile(s.users, "bob")
	data, err := os.ReadFile(alice)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bob, data, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out := s.call(t, "POST", "/v1/login", "", `{"user":"bob","passphrase":"bob passphrase 0001"}`)
	if code != 401 {
		t.Fatalf("login with another user's envelope: %d %v", code, out)
	}
}
