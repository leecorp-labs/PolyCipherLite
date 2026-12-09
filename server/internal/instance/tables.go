package instance

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/codec"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"github.com/leecorp-labs/PolyCipherLite/policy"
)

// Tables created at run time (ARCHITECTURE D35). Their definitions live in
// the reserved table pcl_tables of each database, next to the data (sealed,
// anchored and backed up with it), and are added to the tables of the policy
// file when the database opens. The keys of their encrypted columns are
// created with them and kept in the same database (keys.go, D37): creating
// a table needs no passphrase.

const tablesTable = "pcl_tables"

// Errors of AddTable.
var (
	ErrTableExists     = errors.New("instance: a table with that name exists")
	ErrUnknownDatabase = errors.New("instance: no database with that name")
)

func ensureTablesStore(ctx context.Context, db *sql.DB) error {
	_, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS `+tablesTable+` (
		name TEXT PRIMARY KEY, definition TEXT NOT NULL, created_by TEXT NOT NULL, created_at TEXT NOT NULL)`)
	return err
}

// storedTables reads the tables created at run time.
func storedTables(ctx context.Context, db *sql.DB) ([]policy.Table, error) {
	rows, err := db.QueryContext(ctx, `SELECT definition FROM `+tablesTable+` ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []policy.Table
	for rows.Next() {
		var raw string
		var t policy.Table
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(raw), &t); err != nil {
			return nil, fmt.Errorf("%w: %s: %w", ErrPolicyFile, tablesTable, err)
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// AddTable creates table t in the database dbName ("" = the main one): it
// checks the definition against the policy, creates and stores the keys of
// its encrypted columns, creates the table and stores its definition. It
// returns the new policy of the database.
func (i *Instance) AddTable(ctx context.Context, dbName string, t policy.Table, by string) (policy.Policy, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	d := i.main
	if dbName != "" && dbName != i.main.name {
		if d = i.more[dbName]; d == nil {
			return policy.Policy{}, ErrUnknownDatabase
		}
	}
	next := d.policy
	next.Tables = append(append([]policy.Table(nil), d.policy.Tables...), t)
	if err := next.Validate(); err != nil {
		return policy.Policy{}, err
	}
	if exists, err := sqliteHas(ctx, d.db, t.Name); err != nil || exists {
		return policy.Policy{}, errors.Join(err, ErrTableExists)
	}
	if err := i.storeNewKeys(ctx, d.db, tablePurposes(next, t), by); err != nil {
		return policy.Policy{}, err
	}
	if err := d.createStored(ctx, next, t, by, i.ring); err != nil {
		return policy.Policy{}, err
	}
	d.policy = next
	return next, nil
}

// tablePurposes returns the purposes of t's encrypted columns.
func tablePurposes(p policy.Policy, t policy.Table) []string {
	name := t.Name
	if p.Namespace != "" {
		name = p.Namespace + "." + t.Name
	}
	var purposes []string
	for _, c := range t.Columns {
		switch {
		case c.Encrypted && t.TableKey:
			return []string{codec.TablePurpose(name)}
		case c.Encrypted:
			purposes = append(purposes, codec.Purpose(name, c.Name))
		}
	}
	return purposes
}

// createStored stores the definition and creates the table, removing the
// definition again if the table cannot be created.
func (d *database) createStored(ctx context.Context, p policy.Policy, t policy.Table, by string, ring *keyring.Keyring) error {
	db := d.db
	def, err := json.Marshal(t)
	if err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO `+tablesTable+` (name, definition, created_by, created_at) VALUES (?, ?, ?, ?)`,
		t.Name, string(def), by, time.Now().UTC().Format(time.RFC3339)); err != nil {
		return err
	}
	pd, err := policy.New(db, p, ring)
	if err == nil {
		err = pd.CreateTables(ctx)
	}
	if err != nil {
		_, _ = db.ExecContext(ctx, `DELETE FROM `+tablesTable+` WHERE name = ?`, t.Name)
	}
	return err
}

// sqliteHas reports whether the database has any table named name, declared
// in a policy or not.
func sqliteHas(ctx context.Context, db *sql.DB, name string) (bool, error) {
	var n int
	err := db.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name = ?`, name).Scan(&n)
	return n > 0, err
}
