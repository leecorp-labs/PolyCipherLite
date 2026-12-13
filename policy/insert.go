package policy

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

// execer is a *sql.DB or a *sql.Tx.
type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// Insert adds a row and returns its row key. The row key must be given,
// except in a table with AutoIncrement, where SQLite assigns it when it is
// absent: the row is then inserted, the key read back and the encrypted
// columns sealed with it and written, all in one transaction.
func (d *DB) Insert(ctx context.Context, tableName string, row Row) (any, error) {
	t, err := d.table(tableName)
	if err != nil {
		return nil, err
	}
	key := row[t.def.RowKey]
	if key == nil && t.def.AutoIncrement {
		err := d.write(func() (err error) { key, err = d.insertAuto(ctx, t, row); return err })
		return key, err
	}
	rk, err := rowKey(key)
	if err != nil {
		return nil, err
	}
	names, args, err := d.prepare("insert", t, row, rk)
	if err != nil {
		return nil, err
	}
	err = d.write(func() error {
		if err := d.checkLinks(ctx, d.sql, t, row); err != nil {
			return err
		}
		_, err := t.insertRow(ctx, d.sql, append([]string{t.def.RowKey}, names...), append([]any{key}, args...))
		return err
	})
	return key, err
}

// insertAuto inserts a row whose key SQLite assigns (see Insert).
func (d *DB) insertAuto(ctx context.Context, t *table, row Row) (key any, err error) {
	plain, secret, err := d.split(t, row)
	if err != nil {
		return nil, err
	}
	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	names, args, err := d.prepare("insert", t, plain, nil)
	if err != nil {
		return nil, err
	}
	if err := d.checkLinks(ctx, tx, t, row); err != nil {
		return nil, err
	}
	res, err := t.insertRow(ctx, tx, names, args)
	if err != nil {
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	if err := d.sealInto(ctx, tx, t, secret, id); err != nil {
		return nil, err
	}
	return id, tx.Commit()
}

// split separates plaintext and encrypted values, refusing columns without
// a key before anything is written.
func (d *DB) split(t *table, row Row) (plain, secret Row, err error) {
	plain, secret = Row{}, Row{}
	for name, v := range row {
		if name == t.def.RowKey {
			continue
		}
		c, err := d.column("insert", t, name)
		if err != nil {
			return nil, nil, err
		}
		if c.def.Encrypted {
			secret[name] = v
		} else {
			plain[name] = v
		}
	}
	return plain, secret, nil
}

// sealInto seals the encrypted values of row with key id and writes them.
func (d *DB) sealInto(ctx context.Context, tx *sql.Tx, t *table, row Row, id int64) error {
	if len(row) == 0 {
		return nil
	}
	rk, err := rowKey(id)
	if err != nil {
		return err
	}
	names, args, err := d.prepare("insert", t, row, rk)
	if err != nil {
		return err
	}
	_, err = t.updateRow(ctx, tx, names, args, id)
	return err
}

func (t *table) insertRow(ctx context.Context, ex execer, names []string, args []any) (sql.Result, error) {
	if len(names) == 0 {
		return ex.ExecContext(ctx, fmt.Sprintf("INSERT INTO %s DEFAULT VALUES", quote(t.def.Name))) // #nosec G201 -- identifiers come only from the validated policy (quote)
	}
	cols := make([]string, len(names))
	for i, n := range names {
		cols[i] = quote(n)
	}
	q := fmt.Sprintf("INSERT INTO %s (%s) VALUES (?%s)", quote(t.def.Name), strings.Join(cols, ", "), strings.Repeat(", ?", len(names)-1)) // #nosec G201 -- identifiers come only from the validated policy (quote); values are bound parameters
	return ex.ExecContext(ctx, q, args...)
}

func (t *table) updateRow(ctx context.Context, ex execer, names []string, args []any, key any) (sql.Result, error) {
	sets := make([]string, len(names))
	for i, n := range names {
		sets[i] = quote(n) + " = ?"
	}
	q := fmt.Sprintf("UPDATE %s SET %s WHERE %s = ?", quote(t.def.Name), strings.Join(sets, ", "), quote(t.def.RowKey)) // #nosec G201 -- identifiers come only from the validated policy (quote); values are bound parameters
	return ex.ExecContext(ctx, q, append(args, key)...)
}
