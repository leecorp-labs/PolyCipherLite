package policy

import (
	"bytes"
	"context"
	"crypto/subtle"
	"database/sql"
	"fmt"
	"sort"
)

// rowKey encodes a row key value for the associated data. Only types that
// SQLite returns unchanged are accepted, so the key read back from a query
// encodes to the same bytes.
func rowKey(v any) ([]byte, error) {
	switch v.(type) {
	case string, []byte, int, int32, int64:
		return encode(v)
	case nil:
		return nil, ErrNoRowKey
	}
	return nil, fmt.Errorf("%w: row key of type %T", ErrValueType, v)
}

// prepare turns row (without the row key) into column names and arguments,
// sealing encrypted values and adding their blind indexes.
func (d *DB) prepare(op string, t *table, row Row, rk []byte) (names []string, args []any, err error) {
	keys := make([]string, 0, len(row))
	for k := range row {
		if k != t.def.RowKey {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, name := range keys {
		c, err := d.column(op, t, name)
		if err != nil {
			return nil, nil, err
		}
		n, a, err := c.bind(row[name], rk)
		if err != nil {
			return nil, nil, err
		}
		names, args = append(names, n...), append(args, a...)
	}
	return names, args, nil
}

// bind returns the SQL columns and arguments for value v of c: the value
// itself, or its sealed form plus its blind index.
func (c *column) bind(v any, rk []byte) (names []string, args []any, err error) {
	if !c.def.Encrypted || v == nil {
		names, args = []string{c.def.Name}, []any{v}
		if c.def.Index != "" {
			names, args = append(names, c.def.Index), append(args, nil)
		}
		return names, args, nil
	}
	plain, err := encode(v)
	if err != nil {
		return nil, nil, err
	}
	defer clear(plain)
	sealed, err := c.codec.Encrypt(plain, rk)
	if err != nil {
		return nil, nil, err
	}
	names, args = []string{c.def.Name}, []any{sealed}
	if c.def.Index != "" {
		idx, err := c.codec.BlindIndex(plain)
		if err != nil {
			return nil, nil, err
		}
		names, args = append(names, c.def.Index), append(args, idx)
	}
	return names, args, nil
}

// Update changes the given columns of the row with key. The row key itself
// cannot change. It returns sql.ErrNoRows when no row has that key.
func (d *DB) Update(ctx context.Context, tableName string, key any, row Row) error {
	t, err := d.table(tableName)
	if err != nil {
		return err
	}
	rk, err := rowKey(key)
	if err != nil {
		return err
	}
	if v, ok := row[t.def.RowKey]; ok {
		if other, err := rowKey(v); err != nil || !bytes.Equal(other, rk) {
			return ErrRowKeyChange
		}
	}
	names, args, err := d.prepare("update", t, row, rk)
	if err != nil || len(names) == 0 {
		return err
	}
	return d.write(func() error {
		if err := d.checkLinks(ctx, d.sql, t, row); err != nil {
			return err
		}
		return affected(t.updateRow(ctx, d.sql, names, args, key))
	})
}

// Delete removes the row with key. It returns sql.ErrNoRows when no row has
// that key.
func (d *DB) Delete(ctx context.Context, tableName string, key any) error {
	t, err := d.table(tableName)
	if err != nil {
		return err
	}
	q := fmt.Sprintf("DELETE FROM %s WHERE %s = ?", quote(t.def.Name), quote(t.def.RowKey)) // #nosec G201 -- identifiers come only from the validated policy (quote); values are bound parameters
	return d.write(func() error { return affected(d.sql.ExecContext(ctx, q, key)) })
}

func affected(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n == 0 {
		return sql.ErrNoRows
	}
	return err
}

// Get returns the row with key, with the given columns (all by default) and
// always the row key. It returns sql.ErrNoRows when no row has that key.
func (d *DB) Get(ctx context.Context, tableName string, key any, columns ...string) (Row, error) {
	t, err := d.table(tableName)
	if err != nil {
		return nil, err
	}
	cols, err := d.readColumns("get", t, columns)
	if err != nil {
		return nil, err
	}
	rows, err := d.query(ctx, t, cols, filter{column: t.def.RowKey, arg: key})
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, sql.ErrNoRows
	}
	return rows[0], nil
}

// FindBy returns the rows whose column equals value. An encrypted column must
// have a blind index; matches are confirmed after decryption.
func (d *DB) FindBy(ctx context.Context, tableName, columnName string, value any, columns ...string) ([]Row, error) {
	t, err := d.table(tableName)
	if err != nil {
		return nil, err
	}
	c, err := d.column("find", t, columnName)
	if err != nil {
		return nil, err
	}
	if len(columns) > 0 { // the searched column is needed to confirm matches
		columns = append(columns, columnName)
	}
	cols, err := d.readColumns("find", t, columns)
	if err != nil {
		return nil, err
	}
	if !c.def.Encrypted {
		return d.query(ctx, t, cols, filter{column: columnName, arg: value})
	}
	if c.def.Index == "" {
		return nil, fmt.Errorf("%w: %s.%s", ErrNotSearchable, tableName, columnName)
	}
	plain, err := encode(value)
	if err != nil {
		return nil, err
	}
	idx, err := c.codec.BlindIndex(plain)
	if err != nil {
		return nil, err
	}
	return d.query(ctx, t, cols, filter{column: c.def.Index, arg: idx, keep: func(r Row) bool {
		got, err := encode(r[columnName])
		return err == nil && subtle.ConstantTimeCompare(got, plain) == 1
	}})
}

// readColumns resolves the requested columns (all when none), checking access.
func (d *DB) readColumns(op string, t *table, requested []string) ([]*column, error) {
	if len(requested) == 0 {
		for _, c := range t.def.Columns {
			requested = append(requested, c.Name)
		}
	}
	seen := map[string]bool{t.def.RowKey: true}
	var cols []*column
	for _, name := range requested {
		if seen[name] {
			continue
		}
		seen[name] = true
		c, err := d.column(op, t, name)
		if err != nil {
			return nil, err
		}
		cols = append(cols, c)
	}
	return cols, nil
}

// BlindIndex returns the blind index of value for the indexed encrypted
// column table.column, for queries written by hand (`WHERE <index> = ?`). It
// needs the column key (ErrNoAccess otherwise, audited) and a column with an
// Index (ErrNotSearchable otherwise).
func (d *DB) BlindIndex(tableName, columnName string, value any) ([]byte, error) {
	t, err := d.table(tableName)
	if err != nil {
		return nil, err
	}
	c, err := d.column("index", t, columnName)
	if err != nil {
		return nil, err
	}
	if !c.def.Encrypted || c.def.Index == "" {
		return nil, fmt.Errorf("%w: %s.%s", ErrNotSearchable, tableName, columnName)
	}
	plain, err := encode(value)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	return c.codec.BlindIndex(plain)
}
