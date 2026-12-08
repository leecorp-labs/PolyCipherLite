package aeadvfs_test

import (
	"crypto/rand"
	"errors"
	"path/filepath"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"github.com/ncruces/go-sqlite3"
)

// copyKeyring returns an independent copy of r as it is now.
func copyKeyring(t *testing.T, r *keyring.Keyring) *keyring.Keyring {
	t.Helper()
	kek := make([]byte, keyring.KeySize)
	_, _ = rand.Read(kek)
	w, err := keyring.NewKeyWrapper(kek)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := r.Seal(w)
	if err != nil {
		t.Fatal(err)
	}
	c, err := keyring.Open(sealed, w)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestRotation: after Rotate, new pages are sealed with the new key, old
// pages still open with the old one, and VACUUM re-seals everything.
func TestRotation(t *testing.T) {
	name, r := newVFS(t)
	path := filepath.Join(t.TempDir(), "t.db")
	db := open(t, path, name, "DELETE")
	fill(t, db, 0, 100)
	_ = db.Close()
	beforeRotation := copyKeyring(t, r)

	if _, err := r.Rotate(purpose); err != nil {
		t.Fatal(err)
	}
	db = open(t, path, name, "DELETE")
	fill(t, db, 100, rows)
	if err := check(db, rows); err != nil {
		t.Fatalf("mixed old and new pages: %v", err)
	}
	_ = db.Close()

	// A keyring without the new key cannot read the pages sealed after the
	// rotation: proof that they use the new key.
	if err := check(open(t, path, register(t, beforeRotation), "DELETE"), rows); !errors.Is(err, sqlite3.IOERR_DATA) {
		t.Fatalf("pre-rotation keyring read post-rotation pages: %v", err)
	}

	db = open(t, path, name, "DELETE")
	exec(t, db, `VACUUM`)
	_ = db.Close()
	if err := check(open(t, path, register(t, copyKeyring(t, r)), "DELETE"), rows); err != nil {
		t.Fatalf("after VACUUM: %v", err)
	}
}
