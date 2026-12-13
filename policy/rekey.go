package policy

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/leecorp-labs/PolyCipherLite/codec"
)

// Key retirement support (ARCHITECTURE D26): count the sealed cells per key id,
// re-encrypt them with the active keys, and check that a key can go.

// Errors of CheckRetire.
var (
	// ErrKeyInUse means sealed cells still use the key: run Reencrypt.
	ErrKeyInUse = errors.New("policy: key still used by sealed values")
	// ErrIndexKey means key id 1 of a purpose with a blind index: it derives
	// the index key (codec.Column.BlindIndex) and must stay.
	ErrIndexKey = errors.New("policy: key 1 derives a blind index and cannot be retired")
)

// purpose returns the keyring purpose of an encrypted column.
func (t *table) purpose(c Column) string {
	if t.def.TableKey {
		return codec.TablePurpose(t.codecName())
	}
	return codec.Purpose(t.codecName(), c.Name)
}

// KeyUsage counts, per keyring purpose, the sealed cells under each key id,
// in every encrypted column of the policy (the key id is readable without
// the key).
func (d *DB) KeyUsage(ctx context.Context) (map[string]map[uint32]int, error) {
	out := map[string]map[uint32]int{}
	for _, t := range d.tables {
		for _, c := range t.def.Columns {
			if !c.Encrypted {
				continue
			}
			p := t.purpose(c)
			if out[p] == nil {
				out[p] = map[uint32]int{}
			}
			if err := d.countColumn(ctx, t, c, out[p]); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

func (d *DB) countColumn(ctx context.Context, t *table, c Column, counts map[uint32]int) error {
	q := fmt.Sprintf("SELECT %s FROM %s WHERE %s IS NOT NULL", quote(c.Name), quote(t.def.Name), quote(c.Name)) // #nosec G201 -- identifiers come only from the validated policy (quote)
	rows, err := d.sql.QueryContext(ctx, q)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var sealed []byte
		if err := rows.Scan(&sealed); err != nil {
			return err
		}
		id, err := codec.KeyID(sealed)
		if err != nil {
			return fmt.Errorf("%s.%s: %w", t.def.Name, c.Name, err)
		}
		counts[id]++
	}
	return rows.Err()
}

// CheckRetire reports whether key id of purpose can be retired: no sealed
// cell uses it and it does not derive a blind index.
func (d *DB) CheckRetire(ctx context.Context, purpose string, id uint32) error {
	for _, t := range d.tables {
		for _, c := range t.def.Columns {
			if c.Encrypted && c.Index != "" && id == 1 && t.purpose(c) == purpose {
				return ErrIndexKey
			}
		}
	}
	usage, err := d.KeyUsage(ctx)
	if err != nil {
		return err
	}
	if n := usage[purpose][id]; n > 0 {
		return fmt.Errorf("%w: %d values", ErrKeyInUse, n)
	}
	return nil
}

// Reencrypt seals again, with the active key of each purpose, every cell
// sealed with an older key, in the columns this keyring can read. Each table
// changes in one transaction. It returns how many cells changed.
func (d *DB) Reencrypt(ctx context.Context) (int, error) {
	total := 0
	for _, t := range d.tables {
		var cols []*column
		for _, c := range t.def.Columns {
			if col := t.cols[c.Name]; c.Encrypted && col.codec != nil {
				cols = append(cols, col)
			}
		}
		if len(cols) == 0 {
			continue
		}
		var n int
		err := d.write(func() (err error) { n, err = d.reencryptTable(ctx, t, cols); return err })
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}

func (d *DB) reencryptTable(ctx context.Context, t *table, cols []*column) (n int, err error) {
	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	names := []string{quote(t.def.RowKey)}
	for _, c := range cols {
		names = append(names, quote(c.def.Name))
	}
	q := fmt.Sprintf("SELECT %s FROM %s", strings.Join(names, ", "), quote(t.def.Name)) // #nosec G201 -- identifiers come only from the validated policy (quote)
	changes, err := collect(ctx, tx, q, t, cols)
	if err != nil {
		return 0, err
	}
	for _, ch := range changes {
		u := fmt.Sprintf("UPDATE %s SET %s = ? WHERE %s = ?", quote(t.def.Name), quote(ch.col), quote(t.def.RowKey)) // #nosec G201 -- identifiers come only from the validated policy (quote)
		if _, err := tx.ExecContext(ctx, u, ch.sealed, ch.key); err != nil {
			return 0, err
		}
	}
	return len(changes), tx.Commit()
}

type cellChange struct {
	key    any
	col    string
	sealed []byte
}

// collect reads the table and returns the cells to rewrite.
func collect(ctx context.Context, tx *sql.Tx, q string, t *table, cols []*column) ([]cellChange, error) {
	rows, err := tx.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []cellChange
	vals := make([]any, len(cols)+1)
	ptrs := make([]any, len(vals))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	for rows.Next() {
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		rk, err := rowKey(vals[0])
		if err != nil {
			return nil, err
		}
		for i, c := range cols {
			sealed, ok := vals[i+1].([]byte)
			if !ok {
				continue // NULL
			}
			next, changed, err := c.codec.Reencrypt(sealed, rk)
			if err != nil {
				return nil, fmt.Errorf("%s.%s: %w", t.def.Name, c.def.Name, err)
			}
			if changed {
				out = append(out, cellChange{key: vals[0], col: c.def.Name, sealed: next})
			}
		}
	}
	return out, rows.Err()
}
