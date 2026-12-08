// Package state is what the API serves while the instance is open: logins,
// the database pools and the policy. It is nil while sealed.
package state

import (
	"database/sql"
	"sort"

	"github.com/leecorp-labs/PolyCipherLite/policy"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/auth"
)

// Runtime is the open state. Close ends the sessions, closes the databases
// and wipes the keys.
type Runtime struct {
	Auth *auth.Service
	// DB, ReadDB and Policy are the default database (routes without
	// /v1/db/{db}); DefaultName is its name in /v1/db/{db} ("main" when
	// empty).
	DB          *sql.DB
	ReadDB      *sql.DB
	Policy      policy.Policy
	DefaultName string
	// More are the other databases of the instance, by name (PROPOSALS P9).
	More  map[string]*Database
	Close func()
	// Enable enables the seal for good with a new sealed passphrase (it
	// rewrites the server keyring); the gate closes the instance afterwards.
	Enable func(passphrase []byte) error
}

// Database is one database served by the instance.
type Database struct {
	Name    string
	Default bool // grants name its tables without the "<db>." prefix
	DB      *sql.DB
	ReadDB  *sql.DB
	Policy  policy.Policy
}

// Default returns the name of the default database.
func (rt *Runtime) Default() string {
	if rt.DefaultName == "" {
		return "main"
	}
	return rt.DefaultName
}

// Database returns the database called name ("" = the default one).
func (rt *Runtime) Database(name string) (*Database, bool) {
	if name == "" || name == rt.Default() {
		return &Database{Name: rt.Default(), Default: true, DB: rt.DB, ReadDB: rt.ReadDB, Policy: rt.Policy}, true
	}
	d, ok := rt.More[name]
	return d, ok
}

// Names lists the databases, the default one first.
func (rt *Runtime) Names() []string {
	out := make([]string, 0, len(rt.More))
	for n := range rt.More {
		out = append(out, n)
	}
	sort.Strings(out)
	return append([]string{rt.Default()}, out...)
}

// GrantKey is the name of table in the grants: the table alone in the
// default database, "<db>.<table>" in the others.
func (d *Database) GrantKey(table string) string {
	if d.Default {
		return table
	}
	return d.Name + "." + table
}
