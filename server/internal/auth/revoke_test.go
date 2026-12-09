package auth_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/audit"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/auth"
)

// TestRevoke (ARCHITECTURE D29): revoking the access id ends the sessions and
// refuses the login, told only to whoever knows the passphrase; a user
// without an access id cannot be revoked by id.
func TestRevoke(t *testing.T) {
	f, svc := revokeFixture(t)
	token, _, err := svc.Login("alice", []byte("alice pass"), "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Revoke("alice", "socket"); err != nil {
		t.Fatal(err)
	}
	if _, ok := svc.Session(token); ok {
		t.Error("session survived the revocation")
	}
	if _, _, err := svc.Login("alice", []byte("alice pass"), "10.0.0.1"); !errors.Is(err, auth.ErrRevoked) {
		t.Errorf("login after revoke: %v", err)
	}
	if _, _, err := svc.Login("alice", []byte("wrong"), "10.0.0.2"); !errors.Is(err, auth.ErrBadLogin) {
		t.Errorf("wrong passphrase must not reveal the revocation: %v", err)
	}
	if err := svc.Revoke("bob", "socket"); !errors.Is(err, auth.ErrNoAccessID) {
		t.Errorf("revoke without access id: %v", err)
	}
	list, _ := os.ReadFile(serverkeys.RevokedFile(f.dir))
	if !strings.HasPrefix(string(list), "id-alice alice ") {
		t.Errorf("revoked list: %q", list)
	}
	f.expectAudit(t, `"event":"auth.revoke","user":"alice"`)
}

// revokeFixture: alice has grants with an access id; bob has none.
func revokeFixture(t *testing.T) (*fixture, *auth.Service) {
	t.Helper()
	f := newFixture(t)
	gkey := bytes.Repeat([]byte{7}, 32)
	g, err := serverkeys.SealGrants(gkey, serverkeys.Grants{User: "alice", ID: "id-alice"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.dir, "alice.grants"), g, 0o600); err != nil {
		t.Fatal(err)
	}
	f.addUser(t, "bob", "bob pass", true)
	svc, err := auth.New(auth.Config{UsersDir: f.dir, Pepper: pepper, GrantsKey: gkey, TTL: 15 * time.Minute,
		Audit: audit.New(f.log), Now: f.clock.now, Cost: &cost})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	return f, svc
}
