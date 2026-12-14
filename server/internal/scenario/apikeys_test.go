package scenario_test

import (
	"fmt"
	"strings"
	"testing"
)

// TestAPIKeys (ARCHITECTURE D47): a user creates a key for a program; the
// key opens what the user may open and nothing else, follows a change of
// the user's grants, cannot create keys, and stops at once when revoked by
// its owner or an administrator, or when the user is revoked. Other users
// cannot see or revoke it.
func TestAPIKeys(t *testing.T) {
	s := seeded(t)
	s.addUser(t, "boss", "users:email", "users:read,admin")
	s.addUser(t, "bob", "notes", "notes:read")
	boss, alice, bob := s.login(t, "boss"), s.login(t, "alice"), s.login(t, "bob")
	s.expect(t, req{"POST", "/v1/tables", boss, `{` + patientsTable + `}`}, 201, "")

	out := s.expect(t, req{"POST", "/v1/api-keys", alice, `{"name":"report job","expires_days":30}`}, 201, "")
	key := out["token"].(string)
	id := out["key"].(map[string]any)["id"].(string)
	if !strings.HasPrefix(key, "pclk_"+id+"_") {
		t.Fatalf("token: %v", out)
	}
	s.expect(t, req{"POST", "/v1/api-keys", alice, `{"name":""}`}, 400, "bad_key_name")

	// The key opens what alice may open, sealed columns included...
	if got := s.expect(t, req{"GET", "/v1/tables/users/rows/u1", key, ""}, 200, ""); got["email"] != "ana@example.com" || fmt.Sprint(got["salary"]) != "5000" {
		t.Fatalf("read with the key: %v", got)
	}
	s.expect(t, req{"POST", "/v1/tables/notes/rows", key, `{"id":"n9","body":"by the program"}`}, 201, "")
	// ...and nothing else.
	s.expect(t, req{"GET", "/v1/tables/patients/rows/p1", key, ""}, 403, "forbidden")
	s.expect(t, req{"GET", "/v1/users", key, ""}, 403, "forbidden")
	s.expect(t, req{"POST", "/v1/api-keys", key, `{"name":"another"}`}, 403, "key_session")

	// Only its owner and administrators see and revoke it.
	if got := s.expect(t, req{"GET", "/v1/api-keys?all=1", bob, ""}, 200, ""); fmt.Sprint(got["keys"]) != "[]" {
		t.Fatalf("bob sees: %v", got)
	}
	s.expect(t, req{"DELETE", "/v1/api-keys/" + id, bob, ""}, 404, "unknown_key")
	if got := s.expect(t, req{"GET", "/v1/api-keys?user=alice", boss, ""}, 200, ""); !strings.Contains(fmt.Sprint(got["keys"]), "state:active") {
		t.Fatalf("admin listing: %v", got)
	}

	// A change of alice's grants reaches the key.
	s.expect(t, req{"PUT", "/v1/users/alice", boss, `{"tables":{"users":"write","notes":"write"},"decrypt":["users:email","notes"]}`}, 200, "")
	s.expect(t, req{"GET", "/v1/tables/users/rows/u1?columns=salary", key, ""}, 403, "no_key")
	s.expect(t, req{"GET", "/v1/tables/users/rows/u1?columns=email", key, ""}, 200, "")
	alice = s.login(t, "alice") // her own sessions ended with the change; the key's reopened by itself

	// A wrong secret or a malformed token opens nothing.
	s.expect(t, req{"GET", "/v1/session", key[:len(key)-4] + "AAAA", ""}, 401, "unauthorized")
	s.expect(t, req{"GET", "/v1/session", "pclk_nothing", ""}, 401, "unauthorized")

	// Revoked by its owner: stops at once, and stays listed as revoked.
	s.expect(t, req{"DELETE", "/v1/api-keys/" + id, alice, ""}, 204, "")
	s.expect(t, req{"GET", "/v1/session", key, ""}, 401, "unauthorized")
	if got := s.expect(t, req{"GET", "/v1/api-keys", alice, ""}, 200, ""); !strings.Contains(fmt.Sprint(got["keys"]), "state:revoked") {
		t.Fatalf("after revoke: %v", got)
	}

	// Revoked by an administrator, and by revoking the user.
	other := s.expect(t, req{"POST", "/v1/api-keys", bob, `{"name":"bob job"}`}, 201, "")
	bobKey, bobID := other["token"].(string), other["key"].(map[string]any)["id"].(string)
	s.expect(t, req{"GET", "/v1/tables/notes/rows/n1", bobKey, ""}, 200, "")
	s.expect(t, req{"DELETE", "/v1/api-keys/" + bobID, boss, ""}, 204, "")
	s.expect(t, req{"GET", "/v1/tables/notes/rows/n1", bobKey, ""}, 401, "unauthorized")
	third := s.expect(t, req{"POST", "/v1/api-keys", bob, `{"name":"bob job 2"}`}, 201, "")["token"].(string)
	s.expect(t, req{"POST", "/v1/users/bob/revoke", boss, ""}, 204, "")
	s.expect(t, req{"GET", "/v1/tables/notes/rows/n1", third, ""}, 401, "unauthorized")
	for _, ev := range []string{`"event":"apikey.create"`, `"event":"apikey.revoke"`, `"event":"auth.apikey"`} {
		if !strings.Contains(s.log.String(), ev) {
			t.Errorf("not audited: %s", ev)
		}
	}
}
