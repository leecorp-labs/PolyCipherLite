package policy

import (
	"context"
	"fmt"
	"strings"
)

// scanBatch is the number of rows read per query by Scan.
const scanBatch = 500

// Scan calls fn for every row of the table, in storage order, with every
// column: plaintext as stored, encrypted ones decrypted. A value the
// keyring cannot open (no key) or that is not authentic for its row is left
// out of the row and named in unreadable, so one damaged value does not
// stop a recovery. Rows are read in batches; fn runs between them, never
// inside a query. Used by `pclited extract` (ARCHITECTURE D46).
func (d *DB) Scan(ctx context.Context, tableName string, fn func(row Row, unreadable []string) error) error {
	t, err := d.table(tableName)
	if err != nil {
		return err
	}
	names := []string{"_rowid_", quote(t.def.RowKey)}
	for _, c := range t.def.Columns {
		names = append(names, quote(c.Name))
	}
	q := fmt.Sprintf("SELECT %s FROM %s WHERE _rowid_ > ? ORDER BY _rowid_ LIMIT %d", // #nosec G201 -- identifiers come only from the validated policy (quote); values are bound parameters
		strings.Join(names, ", "), quote(t.def.Name), scanBatch)
	var after int64
	for {
		batch, last, err := d.scanBatch(ctx, t, q, after, len(names))
		if err != nil {
			return err
		}
		for _, b := range batch {
			if err := fn(b.row, b.unreadable); err != nil {
				return err
			}
		}
		if len(batch) < scanBatch {
			return nil
		}
		after = last
	}
}

type scanned struct {
	row        Row
	unreadable []string
}

func (d *DB) scanBatch(ctx context.Context, t *table, q string, after int64, width int) ([]scanned, int64, error) {
	rs, err := d.sql.QueryContext(ctx, q, after)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = rs.Close() }()
	vals := make([]any, width)
	ptrs := make([]any, width)
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	var out []scanned
	var last int64
	for rs.Next() {
		if err := rs.Scan(ptrs...); err != nil {
			return nil, 0, err
		}
		last, _ = vals[0].(int64)
		row, unreadable, err := t.openAll(vals[1:])
		if err != nil {
			return nil, 0, err
		}
		out = append(out, scanned{row: row, unreadable: unreadable})
	}
	return out, last, rs.Err()
}

// openAll builds a row from the row key and every column, leaving out the
// values that do not open.
func (t *table) openAll(vals []any) (Row, []string, error) {
	key := vals[0]
	rk, err := rowKey(key)
	if err != nil {
		return nil, nil, err
	}
	row := Row{t.def.RowKey: key}
	var unreadable []string
	for i, def := range t.def.Columns {
		v := vals[i+1]
		c := t.cols[def.Name]
		if !def.Encrypted || v == nil {
			row[def.Name] = v
			continue
		}
		value, ok := c.openValue(v, rk)
		if !ok {
			unreadable = append(unreadable, def.Name)
			continue
		}
		row[def.Name] = value
	}
	return row, unreadable, nil
}

func (c *column) openValue(v any, rk []byte) (any, bool) {
	sealed, ok := v.([]byte)
	if !ok || c == nil || c.codec == nil {
		return nil, false
	}
	plain, err := c.codec.Decrypt(sealed, rk)
	if err != nil {
		return nil, false
	}
	defer clear(plain)
	value, err := decode(plain)
	return value, err == nil
}
