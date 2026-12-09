package keyring_test

import (
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/keyring"
)

// BenchmarkGuessPassphrase measures one passphrase guess against a sealed
// keyring with the default Argon2id cost: the price of every attempt of an
// offline attack on a copied keyring file (THREAT-MODEL).
func BenchmarkGuessPassphrase(b *testing.B) {
	r := keyring.New()
	if _, err := r.Rotate("file:app"); err != nil {
		b.Fatal(err)
	}
	sealed, err := r.SealWithPassphrase([]byte("the right passphrase"))
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := keyring.OpenWithPassphrase(sealed, []byte("a wrong guess")); err == nil {
			b.Fatal("a wrong guess opened the keyring")
		}
	}
}
