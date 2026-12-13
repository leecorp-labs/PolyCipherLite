package policy

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// checkLinks refuses values of References columns that are not row keys of
// the referenced table (ARCHITECTURE D44). It runs inside the write's turn
// of the queue; SQLite also enforces plaintext links where foreign_keys is
// on.
func (d *DB) checkLinks(ctx context.Context, q querier, t *table, row Row) error {
	for _, c := range t.def.Columns {
		v, ok := row[c.Name]
		if c.References == "" || !ok || v == nil {
			continue
		}
		target, err := d.table(c.References)
		if err != nil {
			return err
		}
		var one int
		query := fmt.Sprintf("SELECT 1 FROM %s WHERE %s = ?", quote(target.def.Name), quote(target.def.RowKey)) // #nosec G201 -- identifiers come only from the validated policy (quote); values are bound parameters
		err = q.QueryRowContext(ctx, query, v).Scan(&one)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: %s.%s = %v not in %s", ErrLinkTarget, t.def.Name, c.Name, v, target.def.Name)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

type querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}
