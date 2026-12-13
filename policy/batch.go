package policy

import (
	"bytes"
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// Re-encryption in batches (ARCHITECTURE D38): after a key rotation, values
// under older keys are sealed again a few rows at a time, in short
// transactions, while the table stays in use. Nothing calls it by itself:
// the application decides when and how much.

// ErrVerify means a value sealed again did not read back identical; the
// batch was rolled back.
var ErrVerify = errors.New("policy: re-encrypted value failed verification")

// Batch is the result of one ReencryptBatch.
type Batch struct {
	Values int // values sealed again with the active key
	// Changed values were rewritten by someone else meanwhile and left alone.
	Changed int
	// Unreadable values do not open (altered, or their key is missing). They
	// are never touched, and stay under the old key.
	Unreadable int
	Next       int64 // position to pass to the next call
	Done       bool  // the end of the table was reached
}

// oldCell is one value under an older key, and its replacement.
type oldCell struct {
	rowid    int64
	col      string
	old, new []byte
}

// ReencryptBatch seals again, with the active keys, the values of up to
// limit rows that use older keys, starting after position after (0 = the
// start of the table). Each new value is opened and compared with the old
// one before it is written, and read back before the commit. Values are
// prepared before the write transaction, so writers wait only for the
// updates; a value changed meanwhile is never overwritten.
func (d *DB) ReencryptBatch(ctx context.Context, tableName string, after int64, limit int) (Batch, error) {
	t, err := d.table(tableName)
	if err != nil {
		return Batch{}, err
	}
	if limit < 1 {
		return Batch{}, fmt.Errorf("policy: batch of %d rows", limit)
	}
	cols := t.sealedColumns()
	if len(cols) == 0 {
		return Batch{Next: after, Done: true}, nil
	}
	b, cells, err := d.oldCells(ctx, t, cols, after, limit)
	if err != nil || len(cells) == 0 {
		return b, err
	}
	err = d.write(func() error { b, err = d.replaceCells(ctx, t, cells, b); return err })
	return b, err
}

// PendingValues counts the values of the table that are not under the
// active key of their column. It reads the whole table.
func (d *DB) PendingValues(ctx context.Context, tableName string) (int, error) {
	t, err := d.table(tableName)
	if err != nil {
		return 0, err
	}
	cols := t.sealedColumns()
	if len(cols) == 0 {
		return 0, nil
	}
	conds, args, err := oldConditions(cols)
	if err != nil {
		return 0, err
	}
	var sums []string
	for _, c := range conds {
		sums = append(sums, "coalesce(sum("+c+"), 0)")
	}
	var n int
	q := fmt.Sprintf("SELECT %s FROM %s", strings.Join(sums, " + "), quote(t.def.Name)) // #nosec G201 -- identifiers come only from the validated policy (quote)
	err = d.sql.QueryRowContext(ctx, q, args...).Scan(&n)
	return n, err
}

// sealedColumns returns the encrypted columns the keyring can open.
func (t *table) sealedColumns() []*column {
	var cols []*column
	for _, c := range t.def.Columns {
		if col := t.cols[c.Name]; c.Encrypted && col.codec != nil {
			cols = append(cols, col)
		}
	}
	return cols
}

// oldConditions returns, per column, the SQL condition "holds a value that
// is not under the active key", and its arguments.
func oldConditions(cols []*column) (conds []string, args []any, err error) {
	for _, c := range cols {
		prefix, err := c.codec.ActivePrefix()
		if err != nil {
			return nil, nil, err
		}
		n := quote(c.def.Name)
		conds = append(conds, fmt.Sprintf("(%s IS NOT NULL AND substr(%s, 1, %d) <> ?)", n, n, len(prefix)))
		args = append(args, prefix)
	}
	return conds, args, nil
}

// oldCells reads the next rows with values under older keys and seals them
// again in memory.
func (d *DB) oldCells(ctx context.Context, t *table, cols []*column, after int64, limit int) (b Batch, cells []oldCell, err error) {
	conds, args, err := oldConditions(cols)
	if err != nil {
		return b, nil, err
	}
	names := []string{"_rowid_", quote(t.def.RowKey)}
	for _, c := range cols {
		names = append(names, quote(c.def.Name))
	}
	q := fmt.Sprintf("SELECT %s FROM %s WHERE _rowid_ > ? AND (%s) ORDER BY _rowid_ LIMIT ?", // #nosec G201 -- identifiers come only from the validated policy (quote); values are bound parameters
		strings.Join(names, ", "), quote(t.def.Name), strings.Join(conds, " OR "))
	rows, err := d.sql.QueryContext(ctx, q, append(append([]any{after}, args...), limit)...)
	if err != nil {
		return b, nil, err
	}
	defer func() { _ = rows.Close() }()
	b.Next = after
	n := 0
	vals := make([]any, len(cols)+1)
	ptrs := []any{&b.Next}
	for i := range vals {
		ptrs = append(ptrs, &vals[i])
	}
	for ; rows.Next(); n++ {
		if err := rows.Scan(ptrs...); err != nil {
			return b, nil, err
		}
		if cells, err = resealRow(cols, vals, cells, &b); err != nil {
			return b, nil, fmt.Errorf("%s: %w", t.def.Name, err)
		}
	}
	b.Done = n < limit
	return b, cells, rows.Err()
}

// resealRow appends the new form of each old value of one row (vals: row
// key, then cols).
func resealRow(cols []*column, vals []any, cells []oldCell, b *Batch) ([]oldCell, error) {
	rk, err := rowKey(vals[0])
	if err != nil {
		return nil, err
	}
	for i, c := range cols {
		if vals[i+1] == nil {
			continue
		}
		sealed, ok := vals[i+1].([]byte)
		if !ok {
			b.Unreadable++
			continue
		}
		plain, err := c.codec.Decrypt(sealed, rk)
		if err != nil {
			b.Unreadable++
			continue
		}
		next, changed, err := c.reseal(sealed, plain, rk)
		clear(plain)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", c.def.Name, err)
		}
		if changed {
			cells = append(cells, oldCell{rowid: b.Next, col: c.def.Name, old: sealed, new: next})
		}
	}
	return cells, nil
}

// reseal seals plain again if sealed is under an older key, and checks that
// the result opens to the same bytes.
func (c *column) reseal(sealed, plain, rk []byte) ([]byte, bool, error) {
	next, changed, err := c.codec.Reencrypt(sealed, rk)
	if err != nil || !changed {
		return nil, false, err
	}
	again, err := c.codec.Decrypt(next, rk)
	if err != nil {
		return nil, false, errors.Join(ErrVerify, err)
	}
	defer clear(again)
	if subtle.ConstantTimeCompare(plain, again) != 1 {
		return nil, false, ErrVerify
	}
	return next, true, nil
}

// replaceCells writes the new values in one transaction. Its first
// statement is a write, so it never waits on an outdated snapshot.
func (d *DB) replaceCells(ctx context.Context, t *table, cells []oldCell, b Batch) (Batch, error) {
	tx, err := d.sql.BeginTx(ctx, nil)
	if err != nil {
		return b, err
	}
	for _, c := range cells {
		wrote, err := replaceCell(ctx, tx, t, c)
		if err != nil {
			_ = tx.Rollback()
			b.Values, b.Changed = 0, 0
			return b, err
		}
		if wrote {
			b.Values++
		} else {
			b.Changed++
		}
	}
	if err := tx.Commit(); err != nil {
		b.Values, b.Changed = 0, 0
		return b, err
	}
	return b, nil
}

// replaceCell writes one value, only over the value it was made from, and
// reads it back.
func replaceCell(ctx context.Context, tx *sql.Tx, t *table, c oldCell) (wrote bool, err error) {
	col, name := quote(c.col), quote(t.def.Name)
	res, err := tx.ExecContext(ctx, fmt.Sprintf("UPDATE %s SET %s = ? WHERE _rowid_ = ? AND %s = ?", name, col, col), c.new, c.rowid, c.old) // #nosec G201 -- identifiers come only from the validated policy (quote)
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return false, err
	}
	var got []byte
	if err := tx.QueryRowContext(ctx, fmt.Sprintf("SELECT %s FROM %s WHERE _rowid_ = ?", col, name), c.rowid).Scan(&got); err != nil { // #nosec G201 -- identifiers come only from the validated policy (quote)
		return false, err
	}
	if !bytes.Equal(got, c.new) {
		return false, ErrVerify
	}
	return true, nil
}

// Check is the result of CheckTable.
type Check struct {
	Values     int // sealed values read
	Unreadable int // values that do not open
	BadIndex   int // values whose blind index does not match
}

// CheckTable opens every sealed value of the table and compares it with its
// blind index, without changing anything. It reads the whole table.
func (d *DB) CheckTable(ctx context.Context, tableName string) (Check, error) {
	var out Check
	t, err := d.table(tableName)
	if err != nil {
		return out, err
	}
	for _, c := range t.sealedColumns() {
		if err := d.checkColumn(ctx, t, c, &out); err != nil {
			return out, err
		}
	}
	return out, nil
}

func (d *DB) checkColumn(ctx context.Context, t *table, c *column, out *Check) error {
	index := "NULL"
	if c.def.Index != "" {
		index = quote(c.def.Index)
	}
	q := fmt.Sprintf("SELECT %s, %s, %s FROM %s WHERE %s IS NOT NULL", quote(t.def.RowKey), quote(c.def.Name), index, quote(t.def.Name), quote(c.def.Name)) // #nosec G201 -- identifiers come only from the validated policy (quote)
	rows, err := d.sql.QueryContext(ctx, q)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var key, sealed any
		var idx []byte
		if err := rows.Scan(&key, &sealed, &idx); err != nil {
			return err
		}
		if err := c.check(key, sealed, idx, out); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (c *column) check(key, sealed any, idx []byte, out *Check) error {
	out.Values++
	rk, err := rowKey(key)
	if err != nil {
		return err
	}
	b, _ := sealed.([]byte)
	plain, err := c.codec.Decrypt(b, rk)
	if err != nil {
		out.Unreadable++
		return nil
	}
	defer clear(plain)
	if c.def.Index == "" {
		return nil
	}
	want, err := c.codec.BlindIndex(plain)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(want, idx) != 1 {
		out.BadIndex++
	}
	return nil
}
