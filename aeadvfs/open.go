package aeadvfs

import (
	"database/sql"
	"errors"
	"net/url"

	"github.com/ncruces/go-sqlite3"
	"github.com/ncruces/go-sqlite3/driver"
)

// ErrLayout means the database was created without the reserved bytes or
// with another page size, so it cannot be protected by this VFS.
var ErrLayout = errors.New("aeadvfs: database page layout is not supported")

// Setup makes SQLite reserve ReserveBytes per page on a new database (it
// runs VACUUM once to apply them) and checks the layout of an existing one.
// Call it first on every connection, before any statement that writes, such
// as PRAGMA journal_mode. Open does it for you.
func Setup(c *sqlite3.Conn) error { return setupSchema(c, "main") }

// setupSchema is Setup for one schema of the connection (main or an
// attached database).
func setupSchema(c *sqlite3.Conn, schema string) error {
	q := `"` + schema + `".` // schema names are validated by the callers
	// Read page 1 first, so an existing database reports its own layout
	// (and a wrong key fails here, before anything is written).
	if err := c.Exec(`PRAGMA ` + q + `schema_version`); err != nil {
		return err
	}
	if err := ensureReserve(c, schema); err != nil {
		return err
	}
	stmt, _, err := c.Prepare(`PRAGMA ` + q + `page_size`)
	if err != nil {
		return err
	}
	defer func() { _ = stmt.Close() }()
	if !stmt.Step() || stmt.ColumnInt(0) != PageSize {
		return errors.Join(ErrLayout, stmt.Err())
	}
	return nil
}

// ensureReserve sets ReserveBytes on a database that has none (new), then
// checks the value.
func ensureReserve(c *sqlite3.Conn, schema string) error {
	r, err := reserve(c, schema)
	if err != nil {
		return err
	}
	if r == 0 {
		if _, err := c.FileControl(schema, sqlite3.FCNTL_RESERVE_BYTES, ReserveBytes); err != nil {
			return err
		}
		if err := c.Exec(`VACUUM "` + schema + `"`); err != nil {
			return err
		}
		if r, err = reserve(c, schema); err != nil {
			return err
		}
	}
	if r != ReserveBytes {
		return ErrLayout
	}
	return nil
}

func reserve(c *sqlite3.Conn, schema string) (int, error) {
	r, err := c.FileControl(schema, sqlite3.FCNTL_RESERVE_BYTES)
	if err != nil {
		return 0, err
	}
	return r.(int), nil
}

// Open opens path through the VFS registered as vfsName, runs Setup on every
// new connection, then init (may be nil) for the caller's own pragmas.
func Open(path, vfsName string, init func(*sqlite3.Conn) error) (*sql.DB, error) {
	if err := checkVFS(vfsName); err != nil {
		return nil, err
	}
	u := url.URL{Scheme: "file", OmitHost: true, Path: path, RawQuery: "vfs=" + url.QueryEscape(vfsName)}
	return driver.Open(u.String(), func(c *sqlite3.Conn) error {
		if err := Setup(c); err != nil {
			return err
		}
		if init != nil {
			return init(c)
		}
		return nil
	})
}
