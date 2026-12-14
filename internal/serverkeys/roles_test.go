package serverkeys_test

import (
	"errors"
	"fmt"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"
)

// TestWithRoles (ARCHITECTURE D45): a user gets the union of its own grants
// and of its roles; the higher table role wins; unknown roles add nothing;
// administration never comes from a role.
func TestWithRoles(t *testing.T) {
	roles := map[string]serverkeys.Role{
		"nurses":  {Name: "nurses", Tables: map[string]string{"patients": "read", "clinic.visits": "write"}, Decrypt: []string{"patients:name"}, Queries: []string{"by_ward"}},
		"doctors": {Name: "doctors", Tables: map[string]string{"patients": "write"}, Decrypt: []string{"patients"}, SQL: true},
	}
	g := serverkeys.Grants{User: "ana", Tables: map[string]string{"notes": "delete"}, Roles: []string{"nurses", "doctors", "ghost"}}
	got := g.WithRoles(roles)
	if fmt.Sprint(got.Tables, got.Decrypt, got.Queries, got.SQL, got.Admin) !=
		"map[clinic.visits:write notes:delete patients:write] [patients patients:name] [by_ward] true false" {
		t.Fatalf("effective: %+v", got)
	}
	if len(g.Tables) != 1 {
		t.Fatalf("the user's own grants changed: %v", g.Tables)
	}
	if err := serverkeys.CheckGroup(serverkeys.Role{Name: "Bad Name"}); !errors.Is(err, serverkeys.ErrRoleName) {
		t.Errorf("bad name: %v", err)
	}
	if err := serverkeys.CheckGroup(serverkeys.Role{Name: "ok", Tables: map[string]string{"t": "admin"}}); !errors.Is(err, serverkeys.ErrRole) {
		t.Errorf("bad table role: %v", err)
	}
}
