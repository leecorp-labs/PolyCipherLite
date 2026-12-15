package instance

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"

	"github.com/leecorp-labs/PolyCipherLite/aeadvfs"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"github.com/leecorp-labs/PolyCipherLite/policy"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/audit"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/queries"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/state"
)

// Many databases in one instance (ARCHITECTURE D30). Each has its own file, its
// own file purpose in the server keyring, its own policy and anchors. The
// policy of every database other than the main one has the namespace of
// its name, so its column and table keys ("column:<db>.<table>.<column>")
// are never shared with another database and a value copied across
// databases does not open.

// ErrDatabases means the list of databases is invalid.
var ErrDatabases = errors.New("instance: invalid databases")

var dbName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,30}$`)

// DatabaseConfig locates one database. In the databases file (JSON) the
// field names are the same: {"Databases":[{"Name":"sales","Path":...}]}.
type DatabaseConfig struct {
	Name             string
	Path             string // database file
	Purpose          string // file layer purpose in the server keyring
	Anchor           string `json:",omitempty"` // optional anchor checked on open
	ContinuousAnchor string `json:",omitempty"` // optional continuous anchor file
	Policy           string `json:",omitempty"` // optional JSON policy
}

// LoadDatabases reads the databases file (empty path = none).
func LoadDatabases(path string) ([]DatabaseConfig, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- databases file from the operator's configuration
	if err != nil {
		return nil, err
	}
	var f struct{ Databases []DatabaseConfig }
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrDatabases, err)
	}
	return f.Databases, nil
}

func (c Config) mainDatabase() DatabaseConfig {
	name := c.MainName
	if name == "" {
		name = "main"
	}
	return DatabaseConfig{Name: name, Path: c.DBPath, Purpose: c.DBPurpose, Anchor: c.AnchorFile,
		ContinuousAnchor: c.ContinuousAnchorFile, Policy: c.PolicyFile}
}

// checkDatabases refuses bad or repeated names, and files or purposes used
// twice (two files under one purpose could have their pages swapped).
func checkDatabases(c Config) error {
	seen := map[string]bool{}
	for _, d := range append([]DatabaseConfig{c.mainDatabase()}, c.Databases...) {
		if !dbName.MatchString(d.Name) || d.Path == "" || d.Purpose == "" {
			return fmt.Errorf("%w: %q needs a name ([a-z][a-z0-9_]), a path and a purpose", ErrDatabases, d.Name)
		}
		for _, k := range []string{"name:" + d.Name, "path:" + d.Path, "purpose:" + d.Purpose} {
			if seen[k] {
				return fmt.Errorf("%w: %s used twice", ErrDatabases, k)
			}
			seen[k] = true
		}
	}
	return nil
}

// database is one open database.
type database struct {
	name   string
	path   string // the database file
	db     *sql.DB
	readDB *sql.DB // query_only pool for the SQL console
	policy policy.Policy
	cont   *aeadvfs.Continuous
	writes *policy.WriteQueue    // queue of writers (D41)
	cp     *aeadvfs.Checkpointer // background checkpoints (D41)
}

// open reads the policy, opens the file and starts the queue and the
// checkpointer (D41).
func (d *database) open(ring *keyring.Keyring, c DatabaseConfig, namespaced bool, t state.Tuning) (err error) {
	if d.policy, err = loadPolicy(c.Policy); err != nil {
		return err
	}
	if err = d.namespace(namespaced); err != nil {
		return err
	}
	if d.db, d.readDB, err = openDB(ring, c); err != nil {
		return err
	}
	return d.startTuning(c.Path, t)
}

// openDatabase opens, checks and prepares one database; namespaced sets the
// policy namespace to the database name.
func (i *Instance) openDatabase(ctx context.Context, c DatabaseConfig, namespaced bool, log *audit.Log) (d *database, err error) {
	ring := i.ring
	d = &database{name: c.Name, path: c.Path}
	defer func() {
		if err != nil {
			_ = d.close()
			d = nil
		}
	}()
	if err = d.open(ring, c, namespaced, i.settings.Writes); err != nil {
		return d, err
	}
	if err = d.addStoredTables(ctx); err != nil {
		return d, err
	}
	if err = i.loadStoredKeys(ctx, d.db); err != nil { // D37
		return d, err
	}
	if err = checkAnchor(ctx, d.db, c.Anchor); err != nil {
		return d, err
	}
	if d.cont, err = startContinuous(ctx, d.db, c.ContinuousAnchor, log); err != nil {
		return d, err
	}
	if err = createTables(ctx, d.db, d.policy, ring); err != nil {
		return d, err
	}
	return d, queries.Ensure(ctx, d.db) // named queries (ARCHITECTURE D33)
}

// namespace gives the policy of a database other than the main one the
// namespace of its name (D30).
func (d *database) namespace(namespaced bool) error {
	if !namespaced {
		return nil
	}
	if d.policy.Namespace != "" && d.policy.Namespace != d.name {
		return fmt.Errorf("%w: namespace %q must be the database name %q", ErrPolicyFile, d.policy.Namespace, d.name)
	}
	d.policy.Namespace = d.name
	return nil
}

// addStoredTables adds the tables created at run time (D35) to the policy.
func (d *database) addStoredTables(ctx context.Context) error {
	if err := ensureTablesStore(ctx, d.db); err != nil {
		return err
	}
	stored, err := storedTables(ctx, d.db)
	if err != nil {
		return err
	}
	d.policy.Tables = append(d.policy.Tables, stored...)
	return d.policy.Validate()
}

func (d *database) close() error {
	if d.cp != nil {
		d.cp.Stop()
	}
	if d.cont != nil {
		d.cont.Stop()
	}
	if d.readDB != nil {
		_ = d.readDB.Close()
	}
	if d.db != nil {
		return d.db.Close()
	}
	return nil
}

// Databases returns the other databases for the API runtime.
func (i *Instance) Databases() map[string]*state.Database {
	out := map[string]*state.Database{}
	for name, d := range i.more {
		out[name] = &state.Database{Name: name, DB: d.db, ReadDB: d.readDB, Policy: d.policy, Writes: d.writes}
	}
	return out
}

// MainName returns the name of the main database.
func (i *Instance) MainName() string { return i.main.name }
