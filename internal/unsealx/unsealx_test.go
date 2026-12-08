package unsealx_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/internal/unsealx"
)

func TestRoundTrip(t *testing.T) {
	id, priv, err := unsealx.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	m, err := unsealx.Seal(priv.PublicKey().Bytes(), id, []byte("server pass"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(m.Ciphertext, []byte("server pass")) {
		t.Fatal("plaintext in the message")
	}
	got, err := unsealx.Open(priv, m)
	if err != nil || string(got) != "server pass" {
		t.Fatalf("Open = %q, %v", got, err)
	}
}

// TestBoundToSessionAndKey: another session id, another server key or an
// altered byte all fail.
func TestBoundToSessionAndKey(t *testing.T) {
	id, priv, _ := unsealx.NewSession()
	m, _ := unsealx.Seal(priv.PublicKey().Bytes(), id, []byte("p"))
	otherID, otherPriv, _ := unsealx.NewSession()
	with := func(change func(*unsealx.Message)) unsealx.Message {
		c := m
		c.Ciphertext = append([]byte(nil), m.Ciphertext...)
		change(&c)
		return c
	}
	for name, open := range map[string]func() ([]byte, error){
		"other session id": func() ([]byte, error) { return unsealx.Open(priv, with(func(c *unsealx.Message) { c.ID = otherID })) },
		"other server key": func() ([]byte, error) { return unsealx.Open(otherPriv, m) },
		"altered byte": func() ([]byte, error) {
			return unsealx.Open(priv, with(func(c *unsealx.Message) { c.Ciphertext[0] ^= 1 }))
		},
		"short nonce": func() ([]byte, error) {
			return unsealx.Open(priv, with(func(c *unsealx.Message) { c.Nonce = c.Nonce[:4] }))
		},
		"bad public key": func() ([]byte, error) {
			return unsealx.Open(priv, with(func(c *unsealx.Message) { c.PublicKey = []byte("x") }))
		},
	} {
		if _, err := open(); !errors.Is(err, unsealx.ErrExchange) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := unsealx.Seal([]byte("short"), id, []byte("p")); !errors.Is(err, unsealx.ErrExchange) {
		t.Errorf("bad server key: %v", err)
	}
}

// TestLoginBinding: a login message opens only for its user and its use.
func TestLoginBinding(t *testing.T) {
	id, priv, _ := unsealx.NewSession()
	m, err := unsealx.SealFor(priv.PublicKey().Bytes(), id, unsealx.LoginInfo, "alice", []byte("alice pass"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := unsealx.OpenFor(priv, m, unsealx.LoginInfo, "alice"); err != nil || string(got) != "alice pass" {
		t.Fatalf("own user: %q %v", got, err)
	}
	if _, err := unsealx.OpenFor(priv, m, unsealx.LoginInfo, "bob"); !errors.Is(err, unsealx.ErrExchange) {
		t.Errorf("other user: %v", err)
	}
	if _, err := unsealx.Open(priv, m); !errors.Is(err, unsealx.ErrExchange) {
		t.Errorf("login message used to unseal: %v", err)
	}
}
