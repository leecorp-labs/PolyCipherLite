// Command users shows PolyCipherLite with one keyring per person
// (docs/SDK.md, "One keyring or several"): the application holds the file
// key and every column key; each person gets a keyring with only the
// columns they may open, sealed with their own passphrase; after a key
// rotation they get the new key; taking access away is a rotation plus a
// re-encryption; without the file key nobody opens the database alone.
// Every step checks what each person sees. It is built and
// run by the test suite.
package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"github.com/leecorp-labs/PolyCipherLite/aeadvfs"
	"github.com/leecorp-labs/PolyCipherLite/codec"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"github.com/leecorp-labs/PolyCipherLite/policy"
)

var (
	name      = codec.Purpose("patients", "name")
	diagnosis = codec.Purpose("patients", "diagnosis")
	patients  = policy.Policy{Tables: []policy.Table{{Name: "patients", RowKey: "id", Columns: []policy.Column{
		{Name: "name", Encrypted: true}, {Name: "diagnosis", Encrypted: true}, {Name: "ward"},
	}}}}
)

func main() {
	if err := run(os.TempDir()); err != nil {
		log.Fatal(err)
	}
}

func run(dir string) error {
	c, err := openClinic(filepath.Join(dir, "clinic.db"))
	if err != nil {
		return err
	}
	defer func() { _ = c.db.Close() }()
	steps := []func() error{c.givePeople, c.rotate, c.takeAway, c.fileKey}
	for _, step := range steps {
		if err := step(); err != nil {
			return err
		}
	}
	fmt.Println("nurse and doctor saw what their keyrings allow, before and after the rotations")
	return nil
}

// clinic is the application: its keyring holds the file key and every
// column key; nurse and doctor are the keyrings of two people.
type clinic struct {
	path          string
	db            *sql.DB
	app           *keyring.Keyring
	nurse, doctor *keyring.Keyring
}

// ctx is the context of every call of this short program.
var ctx = context.Background()

// sight is what a person must read in one row; "" = refused (no key).
type sight struct{ id, name, diagnosis string }

// openClinic creates the application's keyring and the encrypted database
// with one patient (step 1).
func openClinic(path string) (*clinic, error) {
	c := &clinic{path: path, app: keyring.New()}
	for _, p := range []string{"file:clinic", name, diagnosis} {
		if _, err := c.app.Rotate(p); err != nil {
			return nil, err
		}
	}
	if err := aeadvfs.Register("clinic", c.app, "file:clinic"); err != nil {
		return nil, err
	}
	var err error
	if c.db, err = aeadvfs.Open(path, "clinic", nil); err != nil {
		return nil, err
	}
	full, err := c.full()
	if err == nil {
		err = full.CreateTables(ctx)
	}
	if err == nil {
		_, err = full.Insert(ctx, "patients", policy.Row{"id": "p1", "name": "Ana", "diagnosis": "flu", "ward": "3"})
	}
	return c, err
}

// full is the application's view: every key.
func (c *clinic) full() (*policy.DB, error) { return policy.New(c.db, patients, c.app) }

// givePeople (step 2): one keyring per person with only what they may
// open, each sealed with that person's passphrase.
func (c *clinic) givePeople() error {
	var err error
	if c.nurse, err = person(c.app, "nurse passphrase 0001", name); err != nil {
		return err
	}
	if c.doctor, err = person(c.app, "doctor passphrase 0001", name, diagnosis); err != nil {
		return err
	}
	if err := c.sees(c.nurse, sight{"p1", "Ana", ""}); err != nil { // name yes, diagnosis no
		return fmt.Errorf("nurse: %w", err)
	}
	if err := c.sees(c.doctor, sight{"p1", "Ana", "flu"}); err != nil {
		return fmt.Errorf("doctor: %w", err)
	}
	return rawIsSealed(ctx, c.db)
}

// rotate (step 3): values written from now on use the new key; the doctor
// opens them only after receiving it (Merge).
func (c *clinic) rotate() error {
	if _, err := c.app.Rotate(diagnosis); err != nil {
		return err
	}
	full, err := c.full()
	if err != nil {
		return err
	}
	if _, err := full.Insert(ctx, "patients", policy.Row{"id": "p2", "name": "Bia", "diagnosis": "cold"}); err != nil {
		return err
	}
	if err := c.sees(c.doctor, sight{"p2", "Bia", "cold"}); err == nil {
		return errors.New("the doctor opened a value under a key not received yet")
	}
	newer, err := c.app.Share([]string{diagnosis})
	if err != nil {
		return err
	}
	if err := c.doctor.Merge(newer, []string{diagnosis}); err != nil {
		return err
	}
	if err := c.sees(c.doctor, sight{"p2", "Bia", "cold"}); err != nil {
		return fmt.Errorf("doctor after the new key: %w", err)
	}
	return c.sees(c.doctor, sight{"p1", "Ana", "flu"}) // older values still open
}

// takeAway (step 4): rotate the names, re-encrypt them, and do not give
// the nurse the new key: the key the nurse holds opens nothing any more.
func (c *clinic) takeAway() error {
	if _, err := c.app.Rotate(name); err != nil {
		return err
	}
	full, err := c.full()
	if err != nil {
		return err
	}
	for b := (policy.Batch{}); !b.Done; {
		if b, err = full.ReencryptBatch(ctx, "patients", b.Next, 100); err != nil {
			return err
		}
	}
	if err := c.sees(c.nurse, sight{"p1", "Ana", ""}); err == nil {
		return errors.New("the nurse still opens the names after the re-encryption")
	}
	return nil
}

// fileKey (step 5): opening the file needs the file key; a person's
// keyring without it cannot open the database alone.
func (c *clinic) fileKey() error {
	if err := opensFile(c.nurse, c.path); err == nil {
		return errors.New("a keyring without the file key opened the database")
	}
	return nil
}

// opensFile tries to open and read the database with k alone.
func opensFile(k *keyring.Keyring, path string) error {
	if err := aeadvfs.Register("clinic-person", k, "file:clinic"); err != nil {
		return err
	}
	db, err := aeadvfs.Open(path, "clinic-person", nil)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	var n int
	return db.QueryRow(`SELECT count(*) FROM patients`).Scan(&n)
}

// person makes the keyring of one person with some purposes, seals it with
// their passphrase and opens it again, as their session would.
func person(app *keyring.Keyring, pass string, purposes ...string) (*keyring.Keyring, error) {
	k, err := app.Share(purposes)
	if err != nil {
		return nil, err
	}
	sealed, err := k.SealWithPassphrase([]byte(pass))
	k.Wipe()
	if err != nil {
		return nil, err
	}
	return keyring.OpenWithPassphrase(sealed, []byte(pass))
}

// sees checks what the holder of k reads in one row.
func (c *clinic) sees(k *keyring.Keyring, want sight) error {
	d, err := policy.New(c.db, patients, k)
	if err != nil {
		return err
	}
	row, err := d.Get(ctx, "patients", want.id, "name")
	if err != nil {
		return err
	}
	if row["name"] != want.name {
		return fmt.Errorf("name %v, want %s", row["name"], want.name)
	}
	row, err = d.Get(ctx, "patients", want.id, "diagnosis")
	switch {
	case want.diagnosis == "" && !errors.Is(err, policy.ErrNoAccess):
		return fmt.Errorf("diagnosis without the key: %v %w", row, err)
	case want.diagnosis == "":
		return nil
	case err != nil:
		return err
	case row["diagnosis"] != want.diagnosis:
		return fmt.Errorf("diagnosis %v, want %s", row["diagnosis"], want.diagnosis)
	}
	return nil
}

// rawIsSealed: plain SQL over the open file sees sealed bytes, never the
// value, whoever runs it.
func rawIsSealed(ctx context.Context, db *sql.DB) error {
	var raw []byte
	if err := db.QueryRowContext(ctx, `SELECT diagnosis FROM patients WHERE id = 'p1'`).Scan(&raw); err != nil {
		return err
	}
	if string(raw) == "flu" || len(raw) < 16 {
		return fmt.Errorf("plain SQL read %q", raw)
	}
	return nil
}
