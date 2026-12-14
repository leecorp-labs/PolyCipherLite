// Command writers shows PolyCipherLite with many writers (docs/SDK.md, "Many
// writers" and "Links between tables"): background checkpoints of the WAL,
// a queue of writers, and two tables linked by id and by a blind link, with
// eight goroutines writing at once. It is built and run by the test suite.
package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/aeadvfs"
	"github.com/leecorp-labs/PolyCipherLite/codec"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"github.com/leecorp-labs/PolyCipherLite/policy"
	"github.com/ncruces/go-sqlite3"
)

var clinic = policy.Policy{Tables: []policy.Table{
	{Name: "patients", RowKey: "id", AutoIncrement: true, Columns: []policy.Column{{Name: "name", Encrypted: true}}},
	{Name: "visits", RowKey: "id", Columns: []policy.Column{
		{Name: "patient_id", References: "patients"},                                     // link by id
		{Name: "patient", Encrypted: true, Index: "patient_idx", References: "patients"}, // blind link
		{Name: "note"},
	}},
}}

func main() {
	if err := run(os.TempDir(), 8, 200); err != nil {
		log.Fatal(err)
	}
}

// run writes visits from writers goroutines, each perWriter times, and
// checks every one is found again through the blind link.
func run(dir string, writers, perWriter int) error {
	ctx := context.Background()
	ring, err := newKeyring()
	if err != nil {
		return err
	}
	path := filepath.Join(dir, "clinic.db")
	db, err := openDB(ring, path)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()

	q := &policy.WriteQueue{}
	d, err := policy.New(db, clinic, ring, policy.WithWriteQueue(q))
	if err != nil {
		return err
	}
	cp, err := aeadvfs.StartCheckpointer(db, path, q, aeadvfs.CheckpointSettings{Every: 50 * time.Millisecond, SoftLimit: 1 << 20, HardLimit: 8 << 20})
	if err != nil {
		return err
	}
	defer cp.Stop()
	if err := d.CreateTables(ctx); err != nil {
		return err
	}
	ana, err := d.Insert(ctx, "patients", policy.Row{"name": "Ana"})
	if err != nil {
		return err
	}
	if err := write(ctx, d, ana, writers, perWriter); err != nil {
		return err
	}
	if err := check(ctx, d, ana, writers*perWriter); err != nil {
		return err
	}
	fmt.Printf("%d visits written by %d writers; %d checkpoints in the background\n", writers*perWriter, writers, cp.Stats().Checkpoints)
	return nil
}

func newKeyring() (*keyring.Keyring, error) {
	ring := keyring.New()
	for _, p := range []string{"file:clinic", codec.Purpose("patients", "name"), codec.Purpose("visits", "patient")} {
		if _, err := ring.Rotate(p); err != nil {
			return nil, err
		}
	}
	return ring, nil
}

// openDB opens the encrypted file with the inline checkpoint off (the
// checkpointer runs it) and foreign keys on (links by id are enforced).
func openDB(ring *keyring.Keyring, path string) (*sql.DB, error) {
	if err := aeadvfs.Register("clinic", ring, "file:clinic"); err != nil {
		return nil, err
	}
	return aeadvfs.Open(path, "clinic", func(c *sqlite3.Conn) error {
		return c.Exec("PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON; " + aeadvfs.NoAutoCheckpoint)
	})
}

// check refuses a visit to no patient and finds every visit again through
// the blind link.
func check(ctx context.Context, d *policy.DB, patient any, want int) error {
	if _, err := d.Insert(ctx, "visits", policy.Row{"id": "x", "patient_id": int64(999)}); !errors.Is(err, policy.ErrLinkTarget) {
		return fmt.Errorf("a visit to no patient was accepted: %w", err)
	}
	rows, err := d.FindBy(ctx, "visits", "patient", patient)
	if err != nil {
		return err
	}
	if len(rows) != want {
		return fmt.Errorf("found %d visits through the blind link, want %d", len(rows), want)
	}
	return nil
}

func write(ctx context.Context, d *policy.DB, patient any, writers, perWriter int) error {
	var wg sync.WaitGroup
	errs := make(chan error, writers)
	for w := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range perWriter {
				row := policy.Row{"id": fmt.Sprintf("v%d-%d", w, i), "patient_id": patient, "patient": patient, "note": "check-up"}
				if _, err := d.Insert(ctx, "visits", row); err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	return <-errs
}
