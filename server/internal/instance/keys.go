package instance

import (
	"context"
	"database/sql"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/keyring"
)

// The keys of tables created at run time (ARCHITECTURE D37) live in the
// reserved table pcl_keys of their database, next to the data (sealed by the
// file layer, anchored and backed up with it). Each row is a keyring holding
// the new purposes of one creation, sealed under a key derived from the
// server keyring: a copy of the database is useless without it, and the
// keyring file is never rewritten. They join the server keyring in memory
// when the database opens.

const keysTable = "pcl_keys"

func ensureKeyStore(ctx context.Context, db *sql.DB) error {
	_, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS `+keysTable+` (
		id INTEGER PRIMARY KEY, sealed BLOB NOT NULL, created_by TEXT NOT NULL, created_at TEXT NOT NULL)`)
	return err
}

// loadStoredKeys merges every stored keyring into the server keyring and
// records, per purpose, when its newest key was stored (for rotation).
func (i *Instance) loadStoredKeys(ctx context.Context, db *sql.DB) error {
	if err := ensureKeyStore(ctx, db); err != nil {
		return err
	}
	rows, err := db.QueryContext(ctx, `SELECT sealed, created_at FROM `+keysTable+` ORDER BY id`)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var sealed []byte
		var at string
		if err := rows.Scan(&sealed, &at); err != nil {
			return err
		}
		when, _ := time.Parse(time.RFC3339, at) // a bad date only makes the key look old
		if err := i.mergeSealed(sealed, when); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (i *Instance) mergeSealed(sealed []byte, when time.Time) error {
	r, err := keyring.Open(sealed, i.store)
	if err != nil {
		return err
	}
	defer r.Wipe()
	purposes := r.Purposes()
	if err := i.ring.Merge(r, purposes); err != nil {
		return err
	}
	for _, p := range purposes {
		if cur, ok := i.rotated[p]; !ok || when.After(cur) {
			i.rotated[p] = when
		}
	}
	return nil
}

// saveKeys stores the given purposes of r as one new row and merges them
// into the server keyring.
func (i *Instance) saveKeys(ctx context.Context, db *sql.DB, r *keyring.Keyring, by string) error {
	sealed, err := r.Seal(i.store)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	if _, err := db.ExecContext(ctx, `INSERT INTO `+keysTable+` (sealed, created_by, created_at) VALUES (?, ?, ?)`,
		sealed, by, now.Format(time.RFC3339)); err != nil {
		return err
	}
	return i.mergeSealed(sealed, now)
}

// storeNewKeys creates a key for each purpose the server keyring lacks,
// stores them in db and imports them into the server keyring. A row is never removed, even if the table
// creation fails afterwards: the keys then stay usable for a retry.
func (i *Instance) storeNewKeys(ctx context.Context, db *sql.DB, purposes []string, by string) error {
	ring := i.ring
	fresh := keyring.New()
	defer fresh.Wipe()
	for _, p := range purposes {
		if hasPurpose(ring, p) || hasPurpose(fresh, p) {
			continue
		}
		if _, err := fresh.Rotate(p); err != nil {
			return err
		}
	}
	if len(fresh.Purposes()) == 0 {
		return nil
	}
	return i.saveKeys(ctx, db, fresh, by)
}
