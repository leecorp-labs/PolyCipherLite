package serverkeys_test

import (
	"errors"
	"slices"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
)

func envelopeServer(t *testing.T) *keyring.Keyring {
	t.Helper()
	r := keyring.New()
	for _, p := range []string{serverkeys.PepperPurpose, "file:app", "column:users.email", "column:users.salary",
		"table:docs", "column:sales.users.email", "column:users.email.x"} {
		if _, err := r.Rotate(p); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

// TestDecryptPurposes: whole tables, single columns and tables of other
// databases select exactly their keys, never server or file keys.
func TestDecryptPurposes(t *testing.T) {
	r := envelopeServer(t)
	cases := map[string][]string{
		"users":       {"column:users.email", "column:users.salary"},
		"users:email": {"column:users.email"},
		"docs":        {"table:docs"},
		"sales.users": {"column:sales.users.email"},
		"server":      {},
		"file":        {},
		"users.email": {"column:users.email.x"}, // table email of database users
	}
	for entry, want := range cases {
		if got := serverkeys.DecryptPurposes(r, serverkeys.Grants{Decrypt: []string{entry}}); !slices.Equal(got, want) {
			t.Errorf("%s: got %v; want %v", entry, got, want)
		}
	}
}

// TestEnvelope: the envelope opens only with the user's private key, for
// that user, unaltered, and holds only the granted keys.
func TestEnvelope(t *testing.T) {
	server, gkey := envelopeServer(t), grantsKey(t)
	user := keyring.New()
	pub, err := serverkeys.AddUserKey(user)
	if err != nil {
		t.Fatal(err)
	}
	g := serverkeys.Grants{User: "bob", Decrypt: []string{"users:email"}, PublicKey: pub}
	data, err := serverkeys.SealEnvelope(server, gkey, g)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := serverkeys.OpenEnvelope(user, gkey, "bob", data)
	if err != nil || !slices.Equal(keys.Purposes(), []string{"column:users.email"}) {
		t.Fatalf("open: %v %v", keys, err)
	}
	other := keyring.New()
	if _, err := serverkeys.AddUserKey(other); err != nil {
		t.Fatal(err)
	}
	altered := append([]byte(nil), data...)
	altered[len(altered)/2] ^= 1
	for name, try := range map[string]func() error{
		"other user name": func() error { _, err := serverkeys.OpenEnvelope(user, gkey, "eve", data); return err },
		"other key":       func() error { _, err := serverkeys.OpenEnvelope(other, gkey, "bob", data); return err },
		"other server":    func() error { _, err := serverkeys.OpenEnvelope(user, grantsKey(t), "bob", data); return err },
		"altered":         func() error { _, err := serverkeys.OpenEnvelope(user, gkey, "bob", altered); return err },
	} {
		if err := try(); !errors.Is(err, serverkeys.ErrEnvelope) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := serverkeys.SealEnvelope(server, gkey, serverkeys.Grants{User: "bob"}); !errors.Is(err, serverkeys.ErrNoPublicKey) {
		t.Errorf("no public key: %v", err)
	}
}
