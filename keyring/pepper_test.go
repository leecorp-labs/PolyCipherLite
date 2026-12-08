package keyring_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/keyring"
)

var (
	pepperA = bytes.Repeat([]byte{0xA}, keyring.MinPepperSize)
	pepperB = bytes.Repeat([]byte{0xB}, keyring.MinPepperSize)
)

func sealPeppered(t *testing.T, pepper []byte) []byte {
	t.Helper()
	r := keyring.New(fast, keyring.WithPepper(pepper))
	mustRotate(t, r, "file:app")
	sealed, err := r.SealWithPassphrase([]byte("pass"))
	if err != nil {
		t.Fatal(err)
	}
	return sealed
}

func TestPepperRoundTrip(t *testing.T) {
	sealed := sealPeppered(t, pepperA)
	r, err := keyring.OpenWithPassphrase(sealed, []byte("pass"), keyring.WithPepper(pepperA))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Active("file:app"); err != nil {
		t.Fatal(err)
	}
}

// TestPepperIsRequired: without the pepper, or with another one, the right
// passphrase is not enough (a stolen keyring file cannot be attacked offline).
func TestPepperIsRequired(t *testing.T) {
	sealed := sealPeppered(t, pepperA)
	if _, err := keyring.OpenWithPassphrase(sealed, []byte("pass")); !errors.Is(err, keyring.ErrPepperRequired) {
		t.Fatalf("without pepper: %v", err)
	}
	if _, err := keyring.OpenWithPassphrase(sealed, []byte("pass"), keyring.WithPepper(pepperB)); !errors.Is(err, keyring.ErrWrongKey) {
		t.Fatalf("other pepper: %v", err)
	}
}

// TestPepperDowngradeRefused: a caller with a pepper refuses a keyring sealed
// without one, so a writer of the keyring store cannot plant a keyring
// sealed under a passphrase of their choice.
func TestPepperDowngradeRefused(t *testing.T) {
	r := keyring.New(fast)
	mustRotate(t, r, "file:app")
	plain, err := r.SealWithPassphrase([]byte("attacker pass"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keyring.OpenWithPassphrase(plain, []byte("attacker pass"), keyring.WithPepper(pepperA)); !errors.Is(err, keyring.ErrFormat) {
		t.Fatalf("unpeppered keyring accepted by a peppered caller: %v", err)
	}
}

// TestPepperFlagIsAuthenticated: removing the pepper flag from the header
// does not turn the keyring into an unpeppered one.
func TestPepperFlagIsAuthenticated(t *testing.T) {
	sealed := sealPeppered(t, pepperA)
	stripped := edit(t, sealed, func(m map[string]any) { delete(m["kek"].(map[string]any), "pepper") })
	if _, err := keyring.OpenWithPassphrase(stripped, []byte("pass")); err == nil {
		t.Fatal("keyring opened after stripping the pepper flag")
	}
}

func TestShortPepperRefused(t *testing.T) {
	r := keyring.New(fast, keyring.WithPepper([]byte("short")))
	mustRotate(t, r, "file:app")
	if _, err := r.SealWithPassphrase([]byte("pass")); !errors.Is(err, keyring.ErrFormat) {
		t.Fatalf("short pepper: %v", err)
	}
	if _, err := keyring.New(fast, keyring.WithPepper(nil)).SealWithPassphrase([]byte("pass")); !errors.Is(err, keyring.ErrFormat) {
		t.Fatalf("empty pepper: %v", err)
	}
}
