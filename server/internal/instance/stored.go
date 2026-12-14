package instance

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/state"
)

// Databases created at run time (ARCHITECTURE D43): an administrator adds a
// database without a passphrase. Its file key is made by the server and
// kept, sealed with the server keyring, in pcl_keys of the main database
// (as table keys are, D37); the database is listed in pcl_databases of the
// main database and opens again on every start, after those of
// PCLITE_DATABASES_FILE. Its file is <name>.db next to the main database;
// an existing file is never overwritten.

const databasesTable = "pcl_databases"

// Errors of AddDatabase.
var (
	ErrDatabaseExists = errors.New("instance: a database with that name or file exists")
	ErrDatabaseName   = errors.New("instance: invalid database name")
)

func ensureDatabasesStore(ctx context.Context, db *sql.DB) error {
	_, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS `+databasesTable+` (
		name TEXT PRIMARY KEY, path TEXT NOT NULL, purpose TEXT NOT NULL, created_by TEXT NOT NULL, created_at TEXT NOT NULL)`)
	return err
}

// openStored opens the databases created at run time.
func (i *Instance) openStored(ctx context.Context) error {
	if err := ensureDatabasesStore(ctx, i.main.db); err != nil {
		return err
	}
	rows, err := i.main.db.QueryContext(ctx, `SELECT name, path, purpose FROM `+databasesTable+` ORDER BY name`)
	if err != nil {
		return err
	}
	var list []DatabaseConfig
	for rows.Next() {
		var c DatabaseConfig
		if err := rows.Scan(&c.Name, &c.Path, &c.Purpose); err != nil {
			_ = rows.Close()
			return err
		}
		list = append(list, c)
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, c := range list {
		if _, taken := i.more[c.Name]; taken || c.Name == i.main.name {
			return fmt.Errorf("%w: %s is in the databases file and was also created at run time", ErrDatabases, c.Name)
		}
		d, err := i.openDatabase(ctx, c, true, i.log)
		if err != nil {
			return fmt.Errorf("database %s: %w", c.Name, err)
		}
		i.more[c.Name] = d
	}
	return nil
}

// AddDatabase creates a database at run time and opens it.
func (i *Instance) AddDatabase(ctx context.Context, name, by string) (*state.Database, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if !dbName.MatchString(name) {
		return nil, fmt.Errorf("%w: %q ([a-z][a-z0-9_], up to 31 characters)", ErrDatabaseName, name)
	}
	c := DatabaseConfig{Name: name, Path: filepath.Join(i.dir, name+".db"), Purpose: "file:" + name}
	if _, taken := i.more[name]; taken || name == i.main.name || hasPurpose(i.ring, c.Purpose) {
		return nil, ErrDatabaseExists
	}
	if _, err := os.Stat(c.Path); !errors.Is(err, os.ErrNotExist) {
		return nil, ErrDatabaseExists // never over a file that is there
	}
	err := i.main.writes.Do(func() error {
		if err := i.storeNewKeys(ctx, i.main.db, []string{c.Purpose}, by); err != nil {
			return err
		}
		_, err := i.main.db.ExecContext(ctx, `INSERT INTO `+databasesTable+` (name, path, purpose, created_by, created_at) VALUES (?, ?, ?, ?, ?)`,
			c.Name, c.Path, c.Purpose, by, time.Now().UTC().Format(time.RFC3339))
		return err
	})
	if err != nil {
		return nil, err
	}
	d, err := i.openDatabase(ctx, c, true, i.log)
	if err != nil {
		return nil, err
	}
	i.more[name] = d
	return &state.Database{Name: name, DB: d.db, ReadDB: d.readDB, Policy: d.policy, Writes: d.writes}, nil
}

// ErrNotRemovable means a database that was not created at run time: the
// main one, or one of PCLITE_DATABASES_FILE (remove it from that file).
var ErrNotRemovable = errors.New("instance: only databases created at run time can be removed")

// RemoveDatabase takes a database created at run time out of the instance
// (ARCHITECTURE D48). Nothing is deleted: its files move to
// <folder of the main database>/removed/<name>-<time>/, and its file key
// stays in pcl_keys, so the copy can still be opened (by restoring it as a
// databases-file entry). The name cannot be used again. It returns the
// folder the files went to.
func (i *Instance) RemoveDatabase(ctx context.Context, name string) (string, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if name == i.main.name {
		return "", ErrNotRemovable
	}
	d, ok := i.more[name]
	if !ok {
		return "", ErrUnknownDatabase
	}
	var path string
	err := i.main.db.QueryRowContext(ctx, `SELECT path FROM `+databasesTable+` WHERE name = ?`, name).Scan(&path)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotRemovable
	}
	if err != nil {
		return "", err
	}
	if err := i.main.writes.Do(func() error {
		_, err := i.main.db.ExecContext(ctx, `DELETE FROM `+databasesTable+` WHERE name = ?`, name)
		return err
	}); err != nil {
		return "", err
	}
	delete(i.more, name)
	if err := d.close(); err != nil {
		return "", err
	}
	return setAside(i.dir, name, path)
}

// setAside moves the database file and its WAL and shared-memory files to
// a new folder under removed/.
func setAside(dir, name, path string) (string, error) {
	to := filepath.Join(dir, "removed", name+"-"+time.Now().UTC().Format("20060102T150405Z"))
	if err := os.MkdirAll(to, 0o700); err != nil {
		return "", err
	}
	var errs []error
	for _, suffix := range []string{"", "-wal", "-shm"} {
		err := os.Rename(path+suffix, filepath.Join(to, filepath.Base(path)+suffix))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return to, errors.Join(errs...)
}
