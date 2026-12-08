package serverkeys_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
)

func TestPepper(t *testing.T) {
	r := keyring.New()
	if _, err := serverkeys.Pepper(r); !errors.Is(err, serverkeys.ErrNoPepperKey) {
		t.Fatalf("without the purpose: %v", err)
	}
	if _, err := r.Rotate(serverkeys.PepperPurpose); err != nil {
		t.Fatal(err)
	}
	a, err := serverkeys.Pepper(r)
	b, _ := serverkeys.Pepper(r)
	if err != nil || len(a) != keyring.MinPepperSize || !bytes.Equal(a, b) {
		t.Fatalf("pepper: %d bytes, %v", len(a), err)
	}
}

func TestUserFile(t *testing.T) {
	if p, err := serverkeys.UserFile("/data/users", "alice.b"); err != nil || p != "/data/users/alice.b.keyring" {
		t.Fatalf("valid name: %q %v", p, err)
	}
	for _, bad := range []string{"", "..", "../etc", "a/b", "Alice", "1abc", "a b"} {
		if _, err := serverkeys.UserFile("/data/users", bad); !errors.Is(err, serverkeys.ErrUserName) {
			t.Errorf("%q accepted", bad)
		}
	}
}
