package policy

import (
	"context"
	"fmt"
	"strings"

	"github.com/leecorp-labs/PolyCipherLite/codec"
)

// filter selects rows where column = arg; keep, if set, drops rows after
// decryption.
type filter struct {
	column string
	arg    any
	keep   func(Row) bool
}

// query selects the row key and cols matching f and opens the encrypted
// values with each row's key.
func (d *DB) query(ctx context.Context, t *table, cols []*column, f filter) ([]Row, error) {
	names := []string{quote(t.def.RowKey)}
	for _, c := range cols {
		names = append(names, quote(c.def.Name))
	}
	q := fmt.Sprintf("SELECT %s FROM %s WHERE %s = ?", strings.Join(names, ", "), quote(t.def.Name), quote(f.column)) // #nosec G201 -- identifiers come only from the validated policy (quote); values are bound parameters
	rs, err := d.sql.QueryContext(ctx, q, f.arg)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rs.Close() }()

	var out []Row
	vals := make([]any, len(names))
	ptrs := make([]any, len(names))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	for rs.Next() {
		if err := rs.Scan(ptrs...); err != nil {
			return nil, err
		}
		row, err := open(t, cols, vals)
		if err != nil {
			return nil, err
		}
		if f.keep == nil || f.keep(row) {
			out = append(out, row)
		}
	}
	return out, rs.Err()
}

// open builds a Row from scanned values, decrypting encrypted columns.
func open(t *table, cols []*column, vals []any) (Row, error) {
	key := vals[0]
	rk, err := rowKey(key)
	if err != nil {
		return nil, err
	}
	row := Row{t.def.RowKey: key}
	for i, c := range cols {
		v := vals[i+1]
		if !c.def.Encrypted || v == nil {
			row[c.def.Name] = v
			continue
		}
		sealed, ok := v.([]byte)
		if !ok {
			return nil, fmt.Errorf("%w: %s.%s holds a %T", codec.ErrFormat, t.def.Name, c.def.Name, v)
		}
		plain, err := c.codec.Decrypt(sealed, rk)
		if err != nil {
			return nil, fmt.Errorf("%s.%s: %w", t.def.Name, c.def.Name, err)
		}
		value, err := decode(plain)
		clear(plain)
		if err != nil {
			return nil, err
		}
		row[c.def.Name] = value
	}
	return row, nil
}

// Open decrypts one stored value of table.column, read by other means (for
// example a read-only SQL console), for the row with key. It returns
// ErrNoAccess when the keyring has no key for the column, and the codec
// errors when the value is not authentic for that row. A plaintext column
// returns sealed unchanged.
func (d *DB) Open(tableName, columnName string, key any, sealed []byte) (any, error) {
	t, err := d.table(tableName)
	if err != nil {
		return nil, err
	}
	c, err := d.column("open", t, columnName)
	if err != nil {
		return nil, err
	}
	if !c.def.Encrypted {
		return sealed, nil
	}
	rk, err := rowKey(key)
	if err != nil {
		return nil, err
	}
	plain, err := c.codec.Decrypt(sealed, rk)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	return decode(plain)
}
