package codec_test

import (
	"fmt"
	"log"

	"github.com/leecorp-labs/PolyCipherLite/codec"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"github.com/ncruces/go-sqlite3/driver"
)

// Example stores an encrypted email with a blind index and finds the row by
// email without decrypting the column.
func Example() {
	r := keyring.New()
	if _, err := r.Rotate(codec.Purpose("users", "email")); err != nil {
		log.Fatal(err)
	}
	email, err := codec.NewColumn(r, "users", "email")
	if err != nil {
		log.Fatal(err)
	}

	db, err := driver.Open("file:example?mode=memory")
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.Exec(`CREATE TABLE users (id INTEGER PRIMARY KEY, email BLOB, email_idx BLOB)`); err != nil {
		log.Fatal(err)
	}
	if _, err := db.Exec(`CREATE INDEX users_email_idx ON users (email_idx)`); err != nil {
		log.Fatal(err)
	}

	const id = "42" // the row key binds the value to its row
	sealed, _ := email.Encrypt([]byte("alice@example.com"), []byte(id))
	idx, _ := email.BlindIndex([]byte("alice@example.com"))
	if _, err := db.Exec(`INSERT INTO users (id, email, email_idx) VALUES (?, ?, ?)`, id, sealed, idx); err != nil {
		log.Fatal(err)
	}

	lookup, _ := email.BlindIndex([]byte("alice@example.com"))
	var rowID string
	var stored []byte
	if err := db.QueryRow(`SELECT id, email FROM users WHERE email_idx = ?`, lookup).Scan(&rowID, &stored); err != nil {
		log.Fatal(err)
	}
	plain, err := email.Decrypt(stored, []byte(rowID))
	fmt.Println(string(plain), err)
	// Output: alice@example.com <nil>
}
