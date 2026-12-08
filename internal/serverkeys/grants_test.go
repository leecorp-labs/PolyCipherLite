package serverkeys_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
)

func grantsKey(t *testing.T) []byte {
	t.Helper()
	r := keyring.New()
	if _, err := r.Rotate(serverkeys.PepperPurpose); err != nil {
		t.Fatal(err)
	}
	k, err := serverkeys.GrantsKey(r)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestGrantsRoundTripAndRoles(t *testing.T) {
	key := grantsKey(t)
	g := serverkeys.Grants{User: "alice", Tables: map[string]string{"users": serverkeys.RoleWrite, "notes": serverkeys.RoleRead}}
	sealed, err := serverkeys.SealGrants(key, g)
	if err != nil {
		t.Fatal(err)
	}
	got, err := serverkeys.OpenGrants(key, "alice", sealed)
	if err != nil {
		t.Fatal(err)
	}
	checks := []struct {
		table, role string
		want        bool
	}{
		{"users", "read", true}, {"users", "write", true}, {"users", "delete", false},
		{"notes", "read", true}, {"notes", "write", false}, {"other", "read", false},
	}
	for _, c := range checks {
		if got.Allows(c.table, c.role) != c.want {
			t.Errorf("Allows(%s, %s) != %v", c.table, c.role, c.want)
		}
	}
}

// TestGrantsAreAuthenticated: an edited file, a file of another user, a
// file from another server and a wrong role are all refused.
func TestGrantsAreAuthenticated(t *testing.T) {
	key := grantsKey(t)
	sealed, _ := serverkeys.SealGrants(key, serverkeys.Grants{User: "alice", Tables: map[string]string{"users": "read"}})
	edited := bytes.Replace(sealed, []byte(`"read"`), []byte(`"delete"`), 1)
	if _, err := serverkeys.OpenGrants(key, "alice", edited); !errors.Is(err, serverkeys.ErrGrantsMAC) {
		t.Errorf("edited role: %v", err)
	}
	if _, err := serverkeys.OpenGrants(key, "bob", sealed); !errors.Is(err, serverkeys.ErrGrantsMAC) {
		t.Errorf("another user's file: %v", err)
	}
	if _, err := serverkeys.OpenGrants(grantsKey(t), "alice", sealed); !errors.Is(err, serverkeys.ErrGrantsMAC) {
		t.Errorf("another server: %v", err)
	}
	if _, err := serverkeys.OpenGrants(key, "alice", []byte(strings.Repeat("x", 10))); !errors.Is(err, serverkeys.ErrGrantsShape) {
		t.Errorf("garbage: %v", err)
	}
	if _, err := serverkeys.SealGrants(key, serverkeys.Grants{User: "a", Tables: map[string]string{"t": "admin"}}); !errors.Is(err, serverkeys.ErrRole) {
		t.Errorf("unknown role: %v", err)
	}
}
