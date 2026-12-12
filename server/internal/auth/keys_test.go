package auth_test

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
)

// TestLegacyUserMigrates (ARCHITECTURE D37): a user keyring made before D37
// (column keys, no private key) keeps its access at the first login and is
// rewritten: the keyring holds only a private key, the column keys move to
// an envelope, and the grants list what the user may decrypt.
func TestLegacyUserMigrates(t *testing.T) {
	f := newFixture(t)
	for range 2 { // the second login opens the envelope
		_, sess, err := f.login("alice", "alice pass", "10.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		if p := sess.Keyring.Purposes(); !slices.Equal(p, []string{"column:users.email"}) {
			t.Fatalf("session purposes = %v", p)
		}
		if !slices.Equal(sess.Grants.Decrypt, []string{"users:email"}) || len(sess.Grants.PublicKey) != 32 {
			t.Fatalf("grants = %+v", sess.Grants)
		}
	}
	sealed, _ := os.ReadFile(filepath.Join(f.dir, "alice.keyring"))
	r, err := keyring.OpenWithPassphrase(sealed, []byte("alice pass"), keyring.WithPepper(pepper))
	if err != nil || !slices.Equal(r.Purposes(), []string{serverkeys.UserKeyPurpose}) {
		t.Fatalf("migrated keyring: %v %v", r, err)
	}
	if bytes.Count(f.log.Bytes(), []byte(`"event":"auth.migrate"`)) != 1 {
		t.Fatalf("migration not audited once: %s", f.log)
	}
}

// TestRefreshGivesKeysToLiveSessions: Refresh adds the keys of new decrypt
// grants, and newer keys of held ones (a rotation), to a live session and
// swaps its grants, without a new login.
func TestRefreshGivesKeysToLiveSessions(t *testing.T) {
	f := newFixture(t)
	token, sess, err := f.login("alice", "alice pass", "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	server, err := sess.Keyring.Share([]string{"column:users.email"}) // the server holds the same keys
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"column:users.email", "column:notes.body", "column:notes.title", "column:other.x"} {
		if _, err := server.Rotate(p); err != nil {
			t.Fatal(err)
		}
	}
	g := sess.Grants
	g.Decrypt = append(g.Decrypt, "notes")
	g.Tables = map[string]string{"notes": serverkeys.RoleDelete}
	if err := f.svc.Refresh("alice", g, server); err != nil {
		t.Fatal(err)
	}
	got, ok := f.svc.Session(token)
	if !ok || !got.Grants.Allows("notes", serverkeys.RoleDelete) {
		t.Fatalf("grants not refreshed: %+v", got)
	}
	want := []string{"column:notes.body", "column:notes.title", "column:users.email"}
	if p := got.Keyring.Purposes(); !slices.Equal(p, want) {
		t.Fatalf("session purposes = %v; want %v", p, want)
	}
	if id, _ := got.Keyring.ActiveID("column:users.email"); id != 2 {
		t.Fatalf("rotated key not delivered: active %d", id)
	}
}
