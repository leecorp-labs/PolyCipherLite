// Package state is what the API serves while the instance is open: logins,
// the database pools and the policy. It is nil while sealed.
package state

import (
	"context"
	"database/sql"
	"sort"
	"sync"

	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"
	"github.com/leecorp-labs/PolyCipherLite/policy"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/admin"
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
	Writes      *policy.WriteQueue // queue of writers of the default database (D41)
	DefaultName string
	// More are the other databases of the instance, by name (ARCHITECTURE D30).
	More  map[string]*Database
	Close func()
	// AddTable creates a table at run time (ARCHITECTURE D35, D37) and
	// returns the new policy of that database; nil when not supported.
	AddTable func(ctx context.Context, db string, t policy.Table, by string) (policy.Policy, error)
	// RotateTable gives a table new keys and delivers them; Reencrypt seals
	// again, for a limited time, values under older keys; PendingValues
	// counts those left (ARCHITECTURE D38). nil when not supported.
	RotateTable   func(ctx context.Context, db, table, by string) error
	Reencrypt     func(ctx context.Context, db, table, by string) (Reencrypted, error)
	PendingValues func(ctx context.Context, db, table string) (int, error)
	// Roles keeps the roles of the instance (D45); nil when not supported.
	Roles RoleStore
	// CreateDatabase creates and opens a database at run time (D43); nil
	// when not supported.
	CreateDatabase func(ctx context.Context, name, by string) (*Database, error)
	// DropDatabase takes a database created at run time out of the instance,
	// setting its files aside (D48); it returns where they went.
	DropDatabase func(ctx context.Context, name string) (string, error)
	// Tuning reads and changes the settings (D41, D42); nil when not
	// supported.
	Tuning Tuner
	// LoginPlaintext tells whether the passphrase itself is accepted at
	// login now (D42); nil = the server's setting.
	LoginPlaintext func() bool
	// Users administers users through the API (ARCHITECTURE D36); nil when
	// not supported.
	Users *admin.Users

	mu sync.RWMutex // guards Policy and the policies of More
	// Enable enables the seal for good with a new sealed passphrase (it
	// rewrites the server keyring); the gate closes the instance afterwards.
	Enable func(passphrase []byte) error
}

// Reencrypted is the result of one run of re-encryption over a table.
type Reencrypted struct {
	Values     int  `json:"values"`     // sealed again with the active key, verified
	Unreadable int  `json:"unreadable"` // do not open: left as they were
	Done       bool `json:"done"`       // the whole table was covered
}

// Tuning is how the instance keeps up with writes (ARCHITECTURE D41): the
// background checkpoints of the WAL, its limits, and the queue of writers.
// It is set by PCLITE_WAL_* and PCLITE_WRITE_QUEUE, and changed at run time
// by an administrator (saved in the main database).
type Tuning struct {
	CheckpointMS int64 `json:"checkpoint_ms"` // between checkpoints
	SoftLimitMB  int64 `json:"wal_soft_limit_mb"`
	HardLimitMB  int64 `json:"wal_hard_limit_mb"`
	WriteQueue   bool  `json:"write_queue"`
}

// RotationSettings are the key rotation and re-encryption settings
// (ARCHITECTURE D38), changeable at run time (D42).
type RotationSettings struct {
	KeyRotationHours int64  `json:"key_rotation_hours"`   // rotate keys older than this; 0 = never
	ReencryptAuto    bool   `json:"reencrypt_auto"`       // re-encrypt on schedule; false = only by hand
	IntervalSeconds  int64  `json:"reencrypt_interval_s"` // between cycles
	BudgetSeconds    int64  `json:"reencrypt_budget_s"`   // longest run per cycle
	Batch            int    `json:"reencrypt_batch"`      // rows per transaction
	Window           string `json:"reencrypt_window"`     // "HH:MM-HH:MM"; empty = any time
}

// AccessSettings are the session, strike and login settings (D24),
// changeable at run time (D42).
type AccessSettings struct {
	SessionTTLSeconds   int64 `json:"session_ttl_s"` // idle session lifetime
	StrikeLimit         int   `json:"strike_limit"`  // strikes that block a user; 0 = audit only
	StrikeWindowSeconds int64 `json:"strike_window_s"`
	LoginPlaintext      bool  `json:"login_plaintext"` // also accept the passphrase itself at login
}

// Settings are the settings an administrator changes at run time; each
// group saved replaces the environment (D41, D42).
type Settings struct {
	Writes   Tuning           `json:"writes"`
	Rotation RotationSettings `json:"rotation"`
	Access   AccessSettings   `json:"access"`
}

// SettingsChange carries the groups to replace; nil keeps a group.
type SettingsChange struct {
	Writes   *Tuning           `json:"writes"`
	Rotation *RotationSettings `json:"rotation"`
	Access   *AccessSettings   `json:"access"`
}

// WALStat tells how the WAL of one database keeps up.
type WALStat struct {
	Database    string `json:"database"`
	FileBytes   int64  `json:"file_bytes"` // the database file itself
	WALBytes    int64  `json:"wal_bytes"`
	LagFrames   int64  `json:"lag_frames"`
	Checkpoints int64  `json:"checkpoints"`
	Truncates   int64  `json:"truncates"`
	Forced      int64  `json:"forced"`
}

// RoleStore keeps the roles (groups of grants) of the instance (D45).
type RoleStore interface {
	Roles() map[string]serverkeys.Role
	SaveRole(ctx context.Context, r serverkeys.Role, by string) error
	DeleteRole(ctx context.Context, name string) error
}

// Tuner reads and changes the settings of the open instance.
type Tuner interface {
	// Settings returns the settings in force and the groups an
	// administrator saved (the others come from the environment).
	Settings() (current Settings, saved []string)
	SetSettings(ctx context.Context, ch SettingsChange, by string) error
	WALStats() []WALStat
}

// Database is one database served by the instance.
type Database struct {
	Name    string
	Default bool // grants name its tables without the "<db>." prefix
	DB      *sql.DB
	ReadDB  *sql.DB
	Policy  policy.Policy
	Writes  *policy.WriteQueue // writes of this database wait their turn here (D41)
}

// Default returns the name of the default database.
func (rt *Runtime) Default() string {
	if rt.DefaultName == "" {
		return "main"
	}
	return rt.DefaultName
}

// Database returns the database called name ("" = the default one), with a
// copy of its current policy.
func (rt *Runtime) Database(name string) (*Database, bool) {
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	if name == "" || name == rt.Default() {
		return &Database{Name: rt.Default(), Default: true, DB: rt.DB, ReadDB: rt.ReadDB, Policy: rt.Policy, Writes: rt.Writes}, true
	}
	d, ok := rt.More[name]
	if !ok {
		return nil, false
	}
	c := *d
	return &c, true
}

// SetPolicy replaces the policy of the database called name (a table was
// created at run time).
func (rt *Runtime) SetPolicy(name string, p policy.Policy) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if name == "" || name == rt.Default() {
		rt.Policy = p
		return
	}
	if d, ok := rt.More[name]; ok {
		d.Policy = p
	}
}

// AddDatabase adds a database created at run time (ARCHITECTURE D43).
func (rt *Runtime) AddDatabase(d *Database) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.More == nil {
		rt.More = map[string]*Database{}
	}
	rt.More[d.Name] = d
}

// RemoveDatabase takes a database out of the runtime (D48).
func (rt *Runtime) RemoveDatabase(name string) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	delete(rt.More, name)
}

// Names lists the databases, the default one first.
func (rt *Runtime) Names() []string {
	rt.mu.RLock()
	defer rt.mu.RUnlock()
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
