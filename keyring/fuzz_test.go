package keyring_test

import (
	"bytes"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/keyring"
)

// Fuzz targets run in several processes, each repeating the setup, and Seal is
// randomized: a seed from another process is a genuine keyring that differs
// from the local one. So success is checked by content, not by bytes; forged
// keyrings are covered by TestTamperedKeyringIsRejected and
// TestCraftedPayloadValidation.

// wellFormed fails unless r holds exactly purpose file:app with key id 1.
func wellFormed(t *testing.T, r *keyring.Keyring) {
	t.Helper()
	k, err := r.Active("file:app")
	if err != nil || k.ID() != 1 || len(k.Bytes()) != keyring.KeySize || len(r.Purposes()) != 1 {
		t.Fatalf("opened keyring is not the genuine one: %v %v", r.Purposes(), err)
	}
}

// FuzzOpen: arbitrary bytes never panic; whatever opens is a genuine keyring.
func FuzzOpen(f *testing.F) {
	kek := bytes.Repeat([]byte{7}, keyring.KeySize)
	w, err := keyring.NewKeyWrapper(kek)
	if err != nil {
		f.Fatal(err)
	}
	r := keyring.New()
	if _, err := r.Rotate("file:app"); err != nil {
		f.Fatal(err)
	}
	seed, err := r.Seal(w)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Add([]byte(`{"format":"polycipherlite-keyring","version":1,"kek":{"kind":"wrapper"}}`))
	f.Add([]byte("{}"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if r, err := keyring.Open(data, w); err == nil {
			wellFormed(t, r)
		}
	})
}

// FuzzOpenWithPassphrase: the parser and the Argon2id bounds hold for any
// input (a crafted file cannot force an expensive derivation or a panic).
func FuzzOpenWithPassphrase(f *testing.F) {
	r := keyring.New(fast)
	if _, err := r.Rotate("file:app"); err != nil {
		f.Fatal(err)
	}
	seed, err := r.SealWithPassphrase([]byte("pass"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Add([]byte(`{"format":"polycipherlite-keyring","version":1,"kek":{"kind":"passphrase","argon2id":{"time":16,"memory_kib":1048576,"threads":64}}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if r, err := keyring.OpenWithPassphrase(data, []byte("pass")); err == nil {
			wellFormed(t, r)
		}
	})
}
