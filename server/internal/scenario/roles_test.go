package scenario_test

import (
	"fmt"
	"strings"
	"testing"
)

// TestRoles (ARCHITECTURE D45): an administrator defines a role once and
// links users to it; members (and their API keys) get its tables and
// encrypted columns at once; changing the role reaches them, and what they
// lose gets new keys; deleting it unlinks them; roles survive a restart.
func TestRoles(t *testing.T) {
	s := seeded(t)
	s.addUser(t, "boss", "users:email", "users:read,admin")
	boss := s.login(t, "boss")
	s.expect(t, req{"POST", "/v1/tables", boss, `{` + patientsTable + `}`}, 201, "")
	s.expect(t, req{"POST", "/v1/tables/patients/rows", boss, `{"id":"p1","name":"Ana","diagnosis":"flu","ward":"3"}`}, 201, "")

	nurses := `{"description":"ward nurses","tables":{"patients":"read"},"decrypt":["patients:name"]}`
	s.expect(t, req{"PUT", "/v1/roles/nurses", boss, nurses}, 200, "")
	s.expect(t, req{"PUT", "/v1/roles/Bad_Name", boss, nurses}, 400, "bad_role_name")
	s.expect(t, req{"PUT", "/v1/roles/ghosts", boss, `{"tables":{"ghost":"read"}}`}, 404, "unknown_table")
	s.expect(t, req{"PUT", "/v1/roles/nurses", s.login(t, "alice"), nurses}, 403, "forbidden")

	nina := `{"name":"nina","roles":["nurses"],"passphrase":{"passphrase":"nina passphrase 0001"}}`
	s.expect(t, req{"POST", "/v1/users", boss, `{"name":"x","roles":["ghost"],"passphrase":{"passphrase":"x passphrase 00001"}}`}, 400, "unknown_role")
	s.expect(t, req{"POST", "/v1/users", boss, nina}, 201, "")
	n := s.login(t, "nina")
	s.expect(t, req{"GET", "/v1/tables/patients/rows/p1?columns=name", n, ""}, 200, "")
	s.expect(t, req{"GET", "/v1/tables/patients/rows/p1?columns=diagnosis", n, ""}, 403, "no_key")
	s.expect(t, req{"POST", "/v1/tables/patients/rows", n, `{"id":"p2","ward":"1"}`}, 403, "forbidden")
	key := s.expect(t, req{"POST", "/v1/api-keys", n, `{"name":"ward app"}`}, 201, "")["token"].(string)
	s.expect(t, req{"GET", "/v1/tables/patients/rows/p1?columns=name", key, ""}, 200, "")

	// The role grows: members get the new column at once (sessions renewed).
	s.expect(t, req{"PUT", "/v1/roles/nurses", boss, `{"tables":{"patients":"read"},"decrypt":["patients"]}`}, 200, "")
	s.expect(t, req{"GET", "/v1/session", n, ""}, 401, "unauthorized")
	n = s.login(t, "nina")
	if got := s.expect(t, req{"GET", "/v1/tables/patients/rows/p1?columns=diagnosis", n, ""}, 200, ""); got["diagnosis"] != "flu" {
		t.Fatalf("after the role grew: %v", got)
	}
	s.expect(t, req{"GET", "/v1/tables/patients/rows/p1?columns=diagnosis", key, ""}, 200, "")

	// The role shrinks: what members lost gets new keys.
	out := s.expect(t, req{"PUT", "/v1/roles/nurses", boss, nurses}, 200, "")
	if fmt.Sprint(out["rotated"]) != "[patients]" {
		t.Fatalf("shrinking did not rotate: %v", out)
	}
	n = s.login(t, "nina")
	s.expect(t, req{"GET", "/v1/tables/patients/rows/p1?columns=diagnosis", n, ""}, 403, "no_key")
	s.expect(t, req{"GET", "/v1/tables/patients/rows/p1?columns=diagnosis", key, ""}, 403, "no_key")

	out = s.expect(t, req{"GET", "/v1/roles", boss, ""}, 200, "")
	if !strings.Contains(fmt.Sprint(out["roles"]), "members:[nina]") {
		t.Fatalf("roles: %v", out)
	}
	users := fmt.Sprint(s.expect(t, req{"GET", "/v1/users", boss, ""}, 200, "")["users"])
	if !strings.Contains(users, "roles:[nurses]") {
		t.Fatalf("users: %v", users)
	}

	s.close()
	if err := s.start(t); err != nil {
		t.Fatal(err)
	}
	boss, n = s.login(t, "boss"), s.login(t, "nina")
	s.expect(t, req{"GET", "/v1/tables/patients/rows/p1?columns=name", n, ""}, 200, "")

	// Deleted: members are unlinked and lose its tables.
	s.expect(t, req{"DELETE", "/v1/roles/nurses", boss, ""}, 200, "")
	s.expect(t, req{"DELETE", "/v1/roles/nurses", boss, ""}, 404, "unknown_role")
	n = s.login(t, "nina")
	s.expect(t, req{"GET", "/v1/tables/patients/rows/p1?columns=name", n, ""}, 403, "forbidden")
	if users := fmt.Sprint(s.expect(t, req{"GET", "/v1/users", boss, ""}, 200, "")["users"]); strings.Contains(users, "nurses") {
		t.Fatalf("still linked: %v", users)
	}
}
