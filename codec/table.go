package codec

import (
	"errors"

	"github.com/leecorp-labs/PolyCipherLite/internal/aeadcache"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
)

// Table encrypts every column of one table under a single key, the purpose
// "table:<table>". Rotating that purpose rotates all its columns at once.
// Each column keeps its own associated data and its own blind-index key, so
// a value moved between columns of the same table still fails to decrypt and
// equal values in two columns get different indexes.
//
// Use a Table when the whole table is sensitive; use NewColumn when only some
// columns are, or when columns need independent keys.
type Table struct {
	name  string
	aeads *aeadcache.Cache
}

// NewTable returns the codec of table. Names follow the keyring purpose
// syntax (lowercase); the purpose "table:<table>" must already have a key.
func NewTable(r *keyring.Keyring, table string) (*Table, error) {
	if r == nil {
		return nil, errors.New("codec: nil keyring")
	}
	purpose := TablePurpose(table)
	if _, err := r.ActiveID(purpose); err != nil {
		return nil, err
	}
	return &Table{name: table, aeads: aeadcache.New(r, purpose, labelAEAD)}, nil
}

// TablePurpose returns the keyring purpose that holds the keys of table.
func TablePurpose(table string) string { return "table:" + table }

// Column returns the codec of one column of the table. It shares the table
// key; the column name is bound into every value and into its blind index.
func (t *Table) Column(column string) (*Column, error) {
	if column == "" {
		return nil, errors.New("codec: empty column name")
	}
	return &Column{table: t.name, column: column, aeads: t.aeads, indexLabel: labelIndex + "|" + column}, nil
}
