package instance

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"
)

// Roles (ARCHITECTURE D45): groups of grants an administrator defines once
// and links users to. They are kept in the reserved table pcl_roles of the
// main database (sealed and backed up with it) and cached in memory, so a
// login does not read the database. What a role gives is applied by the
// server at every login and in every envelope; a grants file only names its
// roles.

const rolesTable = "pcl_roles"

// ErrUnknownRole means no role by that name.
var ErrUnknownRole = errors.New("instance: no role with that name")

func ensureRoles(ctx context.Context, db *sql.DB) error {
	_, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS `+rolesTable+` (
		name TEXT PRIMARY KEY, definition TEXT NOT NULL, changed_by TEXT NOT NULL, changed_at TEXT NOT NULL)`)
	return err
}

// loadRoles reads every role of the main database into the cache.
func (i *Instance) loadRoles(ctx context.Context) error {
	if err := ensureRoles(ctx, i.main.db); err != nil {
		return err
	}
	rows, err := i.main.db.QueryContext(ctx, `SELECT definition FROM `+rolesTable)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	i.roles = map[string]serverkeys.Role{}
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return err
		}
		var r serverkeys.Role
		if err := json.Unmarshal([]byte(raw), &r); err != nil {
			return fmt.Errorf("%s: %w", rolesTable, err)
		}
		i.roles[r.Name] = r
	}
	return rows.Err()
}

// Roles returns a copy of every role.
func (i *Instance) Roles() map[string]serverkeys.Role {
	i.mu.Lock()
	defer i.mu.Unlock()
	out := make(map[string]serverkeys.Role, len(i.roles))
	for n, r := range i.roles {
		out[n] = r
	}
	return out
}

// SaveRole creates or replaces a role. Its tables must exist ("<table>" in
// the main database, "<db>.<table>" in the others).
func (i *Instance) SaveRole(ctx context.Context, r serverkeys.Role, by string) error {
	if err := serverkeys.CheckGroup(r); err != nil {
		return err
	}
	if r.Tables == nil {
		r.Tables = map[string]string{}
	}
	sort.Strings(r.Decrypt)
	sort.Strings(r.Queries)
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	for key := range r.Tables {
		if !i.hasTable(key) {
			return fmt.Errorf("%w: %s", ErrUnknownTable, key)
		}
	}
	err = i.main.writes.Do(func() error {
		_, err := i.main.db.ExecContext(ctx, `INSERT INTO `+rolesTable+` (name, definition, changed_by, changed_at) VALUES (?, ?, ?, ?)
			ON CONFLICT(name) DO UPDATE SET definition = excluded.definition, changed_by = excluded.changed_by, changed_at = excluded.changed_at`,
			r.Name, string(raw), by, time.Now().UTC().Format(time.RFC3339))
		return err
	})
	if err == nil {
		i.roles[r.Name] = r
	}
	return err
}

// DeleteRole removes a role; users linked to it lose what it gave.
func (i *Instance) DeleteRole(ctx context.Context, name string) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	if _, ok := i.roles[name]; !ok {
		return ErrUnknownRole
	}
	err := i.main.writes.Do(func() error {
		_, err := i.main.db.ExecContext(ctx, `DELETE FROM `+rolesTable+` WHERE name = ?`, name)
		return err
	})
	if err == nil {
		delete(i.roles, name)
	}
	return err
}

// hasTable reports whether a grants key ("<table>" or "<db>.<table>")
// names a table of the instance; the lock is held.
func (i *Instance) hasTable(key string) bool {
	d, table := i.main, key
	if db, t, ok := strings.Cut(key, "."); ok {
		if d = i.more[db]; d == nil {
			return false
		}
		table = t
	}
	_, ok := findTable(d.policy, table)
	return ok
}
