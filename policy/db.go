package policy

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/leecorp-labs/PolyCipherLite/codec"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
)

// Row holds column values by name.
type Row map[string]any

// Event reports an access refused for lack of a key. It never carries values.
type Event struct {
	Op     string // insert, get, find, update
	Table  string
	Column string
	Err    error
}

// Option configures a DB.
type Option func(*DB)

// WithAudit receives an Event for every refused access.
func WithAudit(fn func(Event)) Option { return func(d *DB) { d.audit = fn } }

// DB applies a Policy over a *sql.DB with the keys of one keyring.
type DB struct {
	sql    *sql.DB
	tables map[string]*table
	audit  func(Event)
	queue  *WriteQueue // nil: writes do not wait their turn
	low    bool        // writes are background work in the queue (WithLowPriority)
}

type table struct {
	def  Table
	ns   string // Policy.Namespace
	cols map[string]*column
}

// codecName is the table name given to codec: "<namespace>.<table>" or the
// table name alone.
func (t *table) codecName() string {
	if t.ns == "" {
		return t.def.Name
	}
	return t.ns + "." + t.def.Name
}

type column struct {
	def   Column
	codec *codec.Column // nil for plaintext columns and for encrypted ones without a key
}

// New validates p and prepares the codecs the keyring r gives access to.
func New(db *sql.DB, p Policy, r *keyring.Keyring, opts ...Option) (*DB, error) {
	if db == nil || r == nil {
		return nil, errors.New("policy: nil database or keyring")
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	d := &DB{sql: db, tables: map[string]*table{}}
	for _, o := range opts {
		o(d)
	}
	for _, def := range p.Tables {
		t, err := newTable(def, p.Namespace, r)
		if err != nil {
			return nil, err
		}
		d.tables[def.Name] = t
	}
	return d, nil
}

func newTable(def Table, ns string, r *keyring.Keyring) (*table, error) {
	t := &table{def: def, ns: ns, cols: map[string]*column{}}
	var shared *codec.Table
	if def.TableKey {
		var err error
		if shared, err = codec.NewTable(r, t.codecName()); noKeyOK(err) != nil {
			return nil, err
		}
	}
	for _, c := range def.Columns {
		col := &column{def: c}
		if c.Encrypted {
			var err error
			if col.codec, err = columnCodec(t, c, r, shared); noKeyOK(err) != nil {
				return nil, err
			}
		}
		t.cols[c.Name] = col
	}
	return t, nil
}

// columnCodec returns the codec of an encrypted column, or nil when the
// keyring has no key for it.
func columnCodec(t *table, c Column, r *keyring.Keyring, shared *codec.Table) (*codec.Column, error) {
	switch {
	case t.def.TableKey && shared != nil:
		return shared.Column(c.Name)
	case t.def.TableKey:
		return nil, nil // no table key in this keyring
	}
	return codec.NewColumn(r, t.codecName(), c.Name)
}

// noKeyOK treats a missing key as "no access", not as an error.
func noKeyOK(err error) error {
	if errors.Is(err, keyring.ErrUnknownPurpose) {
		return nil
	}
	return err
}

// Readable reports whether the keyring can read column of table (plaintext
// columns are always readable).
func (d *DB) Readable(tableName, columnName string) bool {
	t, ok := d.tables[tableName]
	if !ok {
		return false
	}
	c, ok := t.cols[columnName]
	return columnName == t.def.RowKey || (ok && (!c.def.Encrypted || c.codec != nil))
}

func (d *DB) table(name string) (*table, error) {
	t, ok := d.tables[name]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnknownTable, name)
	}
	return t, nil
}

// column returns the column, or ErrNoAccess (audited) for an encrypted
// column without a key.
func (d *DB) column(op string, t *table, name string) (*column, error) {
	c, ok := t.cols[name]
	if !ok {
		return nil, fmt.Errorf("%w: %s.%s", ErrUnknownColumn, t.def.Name, name)
	}
	if c.def.Encrypted && c.codec == nil {
		err := fmt.Errorf("%w: %s.%s", ErrNoAccess, t.def.Name, name)
		if d.audit != nil {
			d.audit(Event{Op: op, Table: t.def.Name, Column: name, Err: err})
		}
		return nil, err
	}
	return c, nil
}

// foreignKey is the SQL clause of a plaintext References column: the type
// of the referenced row key (INTEGER for an auto-increment one, so values
// compare equal) and REFERENCES.
func foreignKey(c Column, all map[string]*table) string {
	target, ok := all[c.References]
	if c.References == "" || !ok {
		return ""
	}
	typ := ""
	if target.def.AutoIncrement {
		typ = " INTEGER"
	}
	return fmt.Sprintf("%s REFERENCES %s (%s)", typ, quote(target.def.Name), quote(target.def.RowKey))
}

// CreateTables creates the tables and blind-index indexes of the policy if
// they do not exist. Encrypted and index columns are BLOBs.
func (d *DB) CreateTables(ctx context.Context) error {
	names := make([]string, 0, len(d.tables))
	for n := range d.tables {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		for _, stmt := range d.tables[n].ddl(d.tables) {
			if _, err := d.sql.ExecContext(ctx, stmt); err != nil {
				return err
			}
		}
	}
	return nil
}

func (t *table) ddl(all map[string]*table) []string {
	cols := []string{quote(t.def.RowKey) + " PRIMARY KEY NOT NULL"}
	if t.def.AutoIncrement {
		cols[0] = quote(t.def.RowKey) + " INTEGER PRIMARY KEY AUTOINCREMENT"
	}
	var indexes []string
	for _, c := range t.def.Columns {
		if !c.Encrypted {
			cols = append(cols, quote(c.Name)+foreignKey(c, all))
			continue
		}
		cols = append(cols, quote(c.Name)+" BLOB")
		if c.Index != "" {
			cols = append(cols, quote(c.Index)+" BLOB")
			indexes = append(indexes, fmt.Sprintf("CREATE INDEX IF NOT EXISTS %s ON %s (%s)",
				quote(t.def.Name+"_"+c.Index), quote(t.def.Name), quote(c.Index)))
		}
	}
	stmts := []string{fmt.Sprintf("CREATE TABLE IF NOT EXISTS %s (%s)", quote(t.def.Name), strings.Join(cols, ", "))}
	return append(stmts, indexes...)
}
