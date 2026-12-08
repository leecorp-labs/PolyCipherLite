package codec_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/codec"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
)

func newColumn(t testing.TB, r *keyring.Keyring, table, column string) *codec.Column {
	t.Helper()
	if _, err := r.ActiveID(codec.Purpose(table, column)); err != nil {
		if _, err := r.Rotate(codec.Purpose(table, column)); err != nil {
			t.Fatal(err)
		}
	}
	c, err := codec.NewColumn(r, table, column)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func mustEncrypt(t testing.TB, c *codec.Column, plain, row []byte) []byte {
	t.Helper()
	sealed, err := c.Encrypt(plain, row)
	if err != nil {
		t.Fatal(err)
	}
	return sealed
}

func TestRoundTrip(t *testing.T) {
	c := newColumn(t, keyring.New(), "users", "email")
	for _, plain := range [][]byte{nil, []byte("a"), []byte("alice@example.com"), bytes.Repeat([]byte("x"), 1<<20)} {
		sealed := mustEncrypt(t, c, plain, []byte("42"))
		if len(sealed) != len(plain)+codec.Overhead || !codec.IsSealed(sealed) {
			t.Fatalf("sealed size %d for %d bytes", len(sealed), len(plain))
		}
		if len(plain) > 4 && bytes.Contains(sealed, plain) {
			t.Fatal("plaintext visible in the sealed value")
		}
		got, err := c.Decrypt(sealed, []byte("42"))
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("round trip failed: %v", err)
		}
	}
}

func TestEncryptionIsRandomized(t *testing.T) {
	c := newColumn(t, keyring.New(), "users", "email")
	a := mustEncrypt(t, c, []byte("same"), []byte("1"))
	b := mustEncrypt(t, c, []byte("same"), []byte("1"))
	if bytes.Equal(a, b) {
		t.Fatal("equal values must give different ciphertexts")
	}
}

// TestValueIsBoundToItsPlace: a ciphertext moved to another row, another
// column or another keyring fails with ErrTampered.
func TestValueIsBoundToItsPlace(t *testing.T) {
	r := keyring.New()
	email := newColumn(t, r, "users", "email")
	phone := newColumn(t, r, "users", "phone")
	other := newColumn(t, r, "admins", "email")
	sealed := mustEncrypt(t, email, []byte("alice@example.com"), []byte("42"))

	cases := map[string]func() ([]byte, error){
		"other row":     func() ([]byte, error) { return email.Decrypt(sealed, []byte("43")) },
		"empty row key": func() ([]byte, error) { return email.Decrypt(sealed, nil) },
		"other column":  func() ([]byte, error) { return phone.Decrypt(sealed, []byte("42")) },
		"other table":   func() ([]byte, error) { return other.Decrypt(sealed, []byte("42")) },
		"other keyring": func() ([]byte, error) {
			return newColumn(t, keyring.New(), "users", "email").Decrypt(sealed, []byte("42"))
		},
	}
	for name, decrypt := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := decrypt(); !errors.Is(err, codec.ErrTampered) {
				t.Fatalf("err = %v; want ErrTampered", err)
			}
		})
	}
}

func TestEveryByteIsAuthenticated(t *testing.T) {
	c := newColumn(t, keyring.New(), "users", "email")
	sealed := mustEncrypt(t, c, []byte("alice@example.com"), []byte("42"))
	for i := range sealed {
		altered := append([]byte(nil), sealed...)
		altered[i] ^= 0x01
		_, err := c.Decrypt(altered, []byte("42"))
		if !errors.Is(err, codec.ErrTampered) && !errors.Is(err, codec.ErrFormat) {
			t.Fatalf("byte %d altered: err = %v", i, err)
		}
	}
	for _, short := range [][]byte{nil, sealed[:codec.Overhead-1], []byte("PC")} {
		if _, err := c.Decrypt(short, []byte("42")); !errors.Is(err, codec.ErrFormat) {
			t.Fatalf("short input: err = %v; want ErrFormat", err)
		}
	}
}

// rotated returns a column whose purpose has two keys and a value sealed
// with the first one.
func rotated(t *testing.T) (*codec.Column, []byte) {
	t.Helper()
	r := keyring.New()
	c := newColumn(t, r, "users", "email")
	old := mustEncrypt(t, c, []byte("alice@example.com"), []byte("42"))
	if _, err := r.Rotate(codec.Purpose("users", "email")); err != nil {
		t.Fatal(err)
	}
	return c, old
}

func TestRotationKeepsOldValues(t *testing.T) {
	c, old := rotated(t)
	if got, err := c.Decrypt(old, []byte("42")); err != nil || string(got) != "alice@example.com" {
		t.Fatalf("old value after rotation: %v", err)
	}
	if id, _ := codec.KeyID(mustEncrypt(t, c, []byte("x"), []byte("1"))); id != 2 {
		t.Fatalf("new values use key %d; want 2", id)
	}
}

func TestReencrypt(t *testing.T) {
	c, old := rotated(t)
	moved, changed, err := c.Reencrypt(old, []byte("42"))
	if err != nil || !changed {
		t.Fatalf("Reencrypt: changed=%v err=%v", changed, err)
	}
	if id, _ := codec.KeyID(moved); id != 2 {
		t.Fatalf("re-encrypted with key %d; want 2", id)
	}
	if _, changed, err := c.Reencrypt(moved, []byte("42")); err != nil || changed {
		t.Fatalf("second Reencrypt: changed=%v err=%v", changed, err)
	}
	if _, _, err := c.Reencrypt(old, []byte("43")); !errors.Is(err, codec.ErrTampered) {
		t.Fatalf("Reencrypt with wrong row key: %v", err)
	}
}

func TestBlindIndex(t *testing.T) {
	r := keyring.New()
	email := newColumn(t, r, "users", "email")
	phone := newColumn(t, r, "users", "phone")
	a1, _ := email.BlindIndex([]byte("alice@example.com"))
	a2, _ := email.BlindIndex([]byte("alice@example.com"))
	b, _ := email.BlindIndex([]byte("bob@example.com"))
	p, _ := phone.BlindIndex([]byte("alice@example.com"))
	if !bytes.Equal(a1, a2) || bytes.Equal(a1, b) || bytes.Equal(a1, p) {
		t.Fatal("index must be deterministic per value and differ per value and column")
	}
	if _, err := r.Rotate(codec.Purpose("users", "email")); err != nil {
		t.Fatal(err)
	}
	if again, _ := email.BlindIndex([]byte("alice@example.com")); !bytes.Equal(again, a1) {
		t.Fatal("index changed after a rotation")
	}
}

func TestNewColumnErrors(t *testing.T) {
	r := keyring.New()
	if _, err := codec.NewColumn(r, "users", "email"); !errors.Is(err, keyring.ErrUnknownPurpose) {
		t.Errorf("missing key: %v", err)
	}
	if _, err := codec.NewColumn(nil, "users", "email"); err == nil {
		t.Error("nil keyring accepted")
	}
}

func TestIsSealedDistinguishesPlainCells(t *testing.T) {
	c := newColumn(t, keyring.New(), "users", "note")
	if codec.IsSealed([]byte("a plain note")) || codec.IsSealed([]byte("PC")) {
		t.Fatal("plain bytes reported as sealed")
	}
	if !codec.IsSealed(mustEncrypt(t, c, []byte("secret note"), []byte("7"))) {
		t.Fatal("sealed value not recognized")
	}
}

// FuzzDecrypt: arbitrary input never panics, and only the genuine seed
// decrypts. Each fuzz process has its own random key, so seeds from another
// process simply fail to decrypt.
func FuzzDecrypt(f *testing.F) {
	c := newColumn(f, keyring.New(), "users", "email")
	seed := mustEncrypt(f, c, []byte("seed"), []byte("1"))
	f.Add(seed, []byte("1"))
	f.Add([]byte("PC\x01"), []byte(""))
	f.Fuzz(func(t *testing.T, sealed, row []byte) {
		_, err := c.Decrypt(sealed, row)
		if err == nil && (!bytes.Equal(sealed, seed) || string(row) != "1") {
			t.Fatal("forged input decrypted")
		}
	})
}
