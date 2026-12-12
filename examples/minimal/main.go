// Command minimal is the smallest program using PolyCipherLite as a library
// (README, "Use it as a library"): an encrypted file, one sealed column, the
// keyring saved under a passphrase. It is built and run by the test suite.
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"github.com/leecorp-labs/PolyCipherLite/aeadvfs"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"github.com/leecorp-labs/PolyCipherLite/policy"
)

func main() {
	if err := run(os.TempDir()); err != nil {
		log.Fatal(err)
	}
}

func run(dir string) error {
	ctx := context.Background()

	// 1. One keyring: a key for the file, a key for each sealed column.
	ring, err := newKeyring(filepath.Join(dir, "app.keyring"))
	if err != nil {
		return err
	}

	// 2. The database file, encrypted page by page.
	if err := aeadvfs.Register("app", ring, "file:app"); err != nil {
		return err
	}
	db, err := aeadvfs.Open(filepath.Join(dir, "app.db"), "app", nil)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()

	// 3. Declared tables: email is sealed (and searchable), nickname is not.
	users := policy.Policy{Tables: []policy.Table{{Name: "users", RowKey: "id", Columns: []policy.Column{
		{Name: "email", Encrypted: true, Index: "email_idx"}, {Name: "nickname"},
	}}}}
	d, err := policy.New(db, users, ring)
	if err != nil {
		return err
	}
	if err := d.CreateTables(ctx); err != nil {
		return err
	}
	if _, err := d.Insert(ctx, "users", policy.Row{"id": "1", "email": "ana@example.com", "nickname": "ana"}); err != nil {
		return err
	}
	rows, err := d.FindBy(ctx, "users", "email", "ana@example.com")
	if err != nil {
		return err
	}
	fmt.Println(rows[0]["nickname"], rows[0]["email"])
	return nil
}

// newKeyring makes the keys and saves them sealed with a passphrase, apart
// from the database.
func newKeyring(path string) (*keyring.Keyring, error) {
	ring := keyring.New()
	for _, purpose := range []string{"file:app", "column:users.email"} {
		if _, err := ring.Rotate(purpose); err != nil {
			return nil, err
		}
	}
	sealed, err := ring.SealWithPassphrase([]byte("a passphrase of 24 characters or more"))
	if err != nil {
		return nil, err
	}
	return ring, os.WriteFile(path, sealed, 0o600)
}
