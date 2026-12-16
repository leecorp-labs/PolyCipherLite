package instance

import (
	"context"
	"errors"
	"sort"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/policy"
)

// Key rotation and re-encryption (ARCHITECTURE D38). A rotation stores a new
// key per purpose in pcl_keys, which joins the server keyring: values
// written from then on use it, at a cost that does not depend on the table.
// Re-encryption is separate and runs in batches (policy.ReencryptBatch).
// Old keys stay, so backups made before keep opening. Key id 1 of a column
// with a blind index keeps deriving the index (D26).

// Errors of RotateTable.
var (
	ErrUnknownTable = errors.New("instance: no table with that name")
	// ErrKeysInFile means the table's keys are in the server keyring file
	// (tables of the policy file): rotate them offline with pclite.
	ErrKeysInFile = errors.New("instance: the keys of this table are in the keyring file")
	// ErrNoEncrypted means the table has no encrypted column.
	ErrNoEncrypted = errors.New("instance: the table has no encrypted column")
)

// Rotation reports one rotated table.
type Rotation struct {
	Database string
	Table    string
	Purposes []string // the purposes that got a new key
}

// RotateTable gives every encrypted column of table a new key. The new key
// must reach the users before any value is sealed with it.
func (i *Instance) RotateTable(ctx context.Context, dbName, table, by string) (Rotation, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	d, t, err := i.encryptedTable(dbName, table)
	if err != nil {
		return Rotation{}, err
	}
	out := Rotation{Database: d.name, Table: table, Purposes: tablePurposes(d.policy, t)}
	return out, i.rotateKeys(ctx, d, out.Purposes, by)
}

// encryptedTable finds a table with encrypted columns; i.mu held.
func (i *Instance) encryptedTable(dbName, table string) (*database, policy.Table, error) {
	d, err := i.database(dbName)
	if err != nil {
		return nil, policy.Table{}, err
	}
	t, ok := findTable(d.policy, table)
	if !ok {
		return nil, t, ErrUnknownTable
	}
	if len(tablePurposes(d.policy, t)) == 0 {
		return nil, t, ErrNoEncrypted
	}
	return d, t, nil
}

// TableDB returns a policy.DB over one table with encrypted columns, with
// the server keyring, for re-encryption.
func (i *Instance) TableDB(dbName, table string) (*policy.DB, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	d, t, err := i.encryptedTable(dbName, table)
	if err != nil {
		return nil, err
	}
	return policy.New(d.db, policy.Policy{Namespace: d.policy.Namespace, Tables: []policy.Table{t}}, i.ring, policy.WithWriteQueue(d.writes), policy.WithLowPriority()) // re-encryption never delays users' writes
}

// EncryptedTables lists every table with encrypted columns and its purposes.
func (i *Instance) EncryptedTables() []Rotation {
	i.mu.Lock()
	defer i.mu.Unlock()
	var out []Rotation
	for _, d := range i.all() {
		for _, t := range d.policy.Tables {
			if p := tablePurposes(d.policy, t); len(p) > 0 {
				out = append(out, Rotation{Database: d.name, Table: t.Name, Purposes: p})
			}
		}
	}
	return out
}

// StoredPurposes lists the purposes whose keys are in pcl_keys.
func (i *Instance) StoredPurposes() []string {
	i.mu.Lock()
	defer i.mu.Unlock()
	out := make([]string, 0, len(i.rotated))
	for p := range i.rotated {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// rotateKeys adds a new key to each stored purpose and saves them; i.mu
// held.
func (i *Instance) rotateKeys(ctx context.Context, d *database, purposes []string, by string) error {
	for _, p := range purposes {
		if _, ok := i.rotated[p]; !ok {
			return ErrKeysInFile
		}
	}
	fresh, err := i.ring.Share(purposes)
	if err != nil {
		return err
	}
	defer fresh.Wipe()
	for _, p := range purposes {
		if _, err := fresh.Rotate(p); err != nil {
			return err
		}
	}
	return i.saveKeys(ctx, d.db, fresh, by)
}

// DueRotations lists the tables whose newest stored key is older than
// maxAge, by database and name.
func (i *Instance) DueRotations(maxAge time.Duration, now time.Time) []Rotation {
	i.mu.Lock()
	defer i.mu.Unlock()
	var due []Rotation
	for _, d := range i.all() {
		for _, t := range d.policy.Tables {
			purposes := tablePurposes(d.policy, t)
			if i.isDue(purposes, now.Add(-maxAge)) {
				due = append(due, Rotation{Database: d.name, Table: t.Name, Purposes: purposes})
			}
		}
	}
	return due
}

// isDue reports whether every purpose is stored and one is older than limit.
func (i *Instance) isDue(purposes []string, limit time.Time) bool {
	old := false
	for _, p := range purposes {
		at, ok := i.rotated[p]
		if !ok {
			return false
		}
		old = old || at.Before(limit)
	}
	return old
}

// database returns the database dbName ("" = the main one); i.mu held.
func (i *Instance) database(dbName string) (*database, error) {
	if dbName == "" || dbName == i.main.name {
		return i.main, nil
	}
	if d := i.more[dbName]; d != nil {
		return d, nil
	}
	return nil, ErrUnknownDatabase
}

// all returns every database, the main one first, then by name.
func (i *Instance) all() []*database {
	out := []*database{i.main}
	names := make([]string, 0, len(i.more))
	for n := range i.more {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		out = append(out, i.more[n])
	}
	return out
}

func findTable(p policy.Policy, name string) (policy.Table, bool) {
	for _, t := range p.Tables {
		if t.Name == name {
			return t, true
		}
	}
	return policy.Table{}, false
}
