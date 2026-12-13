// Package policy applies a declared encryption policy to SQLite tables
// through database/sql: the caller reads and writes plain Go values, and the
// columns the policy marks as encrypted are sealed with codec before SQL and
// opened after it.
//
// The keyring given to New decides what the caller can access: an encrypted
// column whose key is not in it can be neither read nor written
// (ErrNoAccess). Give each user a keyring holding only the purposes they may
// use (keyring.Share), sealed with that user's own passphrase.
//
// Every SQL statement uses bound parameters for values; identifiers come only
// from the validated policy.
package policy

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// ReservedPrefix starts the names of tables kept by the server itself (for
// example pclited's named queries); policy tables cannot use it.
const ReservedPrefix = "pcl_"

// Policy lists the tables managed by a DB.
type Policy struct {
	// Namespace, when set, prefixes the key purposes and the associated data
	// of every encrypted value ("column:<ns>.<table>.<column>",
	// "table:<ns>.<table>"), so two databases with the same table names
	// never share keys and a value copied from one does not open in the
	// other. Empty keeps the plain names.
	Namespace string `json:",omitempty"`
	Tables    []Table
}

// Table declares one table.
type Table struct {
	Name string
	// RowKey is the plaintext primary key column. Its value is bound into
	// every encrypted value of the row; Insert needs it unless AutoIncrement.
	RowKey string
	// TableKey seals all encrypted columns with one key (codec.Table,
	// purpose "table:<name>"); otherwise each column has its own key
	// (purpose "column:<table>.<column>").
	TableKey bool
	// AutoIncrement makes the row key an INTEGER PRIMARY KEY AUTOINCREMENT:
	// Insert without a key gets one from SQLite (see DB.Insert).
	AutoIncrement bool
	Columns       []Column
}

// Column declares one column other than the row key.
type Column struct {
	Name      string
	Encrypted bool
	// Index, for an encrypted column, names a plaintext column that stores
	// its blind index, so FindBy can search by equality.
	Index string
	// References names a table of the same policy whose row key this column
	// holds (ARCHITECTURE D44). Insert and Update refuse a value that is not
	// a row key of that table (ErrLinkTarget). A plaintext column is also a
	// SQL foreign key ("REFERENCES <table>(<row key>)"; SQLite enforces it,
	// deletes included, on connections with PRAGMA foreign_keys=ON) and joins
	// directly. An encrypted column is a blind link: nobody without its key
	// sees which row it points to, and with an Index the rows that point to
	// one are found with FindBy; deleting the target is not checked.
	References string `json:",omitempty"`
}

// Errors returned by the package. They are part of the API.
var (
	ErrInvalidPolicy = errors.New("policy: invalid policy")
	ErrUnknownTable  = errors.New("policy: table not in policy")
	ErrUnknownColumn = errors.New("policy: column not in policy")
	ErrNoAccess      = errors.New("policy: no key for column")
	ErrNoRowKey      = errors.New("policy: row key missing")
	ErrRowKeyChange  = errors.New("policy: row key cannot be changed")
	ErrNotSearchable = errors.New("policy: column has no blind index")
	// ErrValueType means a value or row key of an unsupported Go type.
	ErrValueType = errors.New("policy: unsupported value type")
	// ErrLinkTarget means a value of a References column that is not a row
	// key of the referenced table.
	ErrLinkTarget = errors.New("policy: no row with that key in the referenced table")
)

// identifier: lowercase SQL identifiers that are also valid keyring purpose
// parts, so names never need escaping beyond double quotes.
var identifier = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrInvalidPolicy}, args...)...)
}

// Validate checks names, uniqueness and index rules.
func (p Policy) Validate() error {
	if p.Namespace != "" && !identifier.MatchString(p.Namespace) {
		return invalid("namespace %q invalid", p.Namespace)
	}
	tables := map[string]bool{}
	for _, t := range p.Tables {
		if !identifier.MatchString(t.Name) || tables[t.Name] {
			return invalid("table name %q invalid or repeated", t.Name)
		}
		if strings.HasPrefix(t.Name, ReservedPrefix) {
			return invalid("table name %q: the prefix %q is reserved", t.Name, ReservedPrefix)
		}
		tables[t.Name] = true
		if err := t.validate(); err != nil {
			return err
		}
	}
	return p.validateLinks(tables)
}

// validateLinks checks that every References names a table of the policy.
func (p Policy) validateLinks(tables map[string]bool) error {
	for _, t := range p.Tables {
		for _, c := range t.Columns {
			if c.References != "" && !tables[c.References] {
				return invalid("%s.%s: references %q, not a table of this database", t.Name, c.Name, c.References)
			}
		}
	}
	return nil
}

func (t Table) validate() error {
	if !identifier.MatchString(t.RowKey) {
		return invalid("%s: row key %q invalid", t.Name, t.RowKey)
	}
	names := map[string]bool{t.RowKey: true}
	for _, c := range t.Columns {
		if !identifier.MatchString(c.Name) || names[c.Name] {
			return invalid("%s: column %q invalid or repeated", t.Name, c.Name)
		}
		names[c.Name] = true
	}
	for _, c := range t.Columns {
		if c.Index == "" {
			continue
		}
		if !c.Encrypted || !identifier.MatchString(c.Index) || names[c.Index] {
			return invalid("%s.%s: index %q invalid, repeated or on a plaintext column", t.Name, c.Name, c.Index)
		}
		names[c.Index] = true
	}
	return nil
}

// quote returns a validated identifier in double quotes.
func quote(name string) string { return `"` + name + `"` }
