package aeadvfs

import (
	"errors"
	"regexp"

	"github.com/ncruces/go-sqlite3"
)

// Attaching another database file (ARCHITECTURE D31). The file layer sees pages,
// not tables, so a table that needs its own file key lives in its own
// database file, registered with its own keyring purpose (Register). ATTACH
// adds that file to a connection as a second schema: its tables become
// visible as "<schema>.<table>" and one query can join both files. Nothing
// is merged: each file stays on disk, sealed with its own key. One keyring
// may hold both purposes; a keyring without the purpose of a file cannot
// attach it.

// ErrSchema means an invalid schema name for Attach.
var ErrSchema = errors.New("aeadvfs: invalid schema name")

var schemaName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,30}$`)

// Attach attaches the database file at path, read through the VFS
// registered as vfsName, as schema on connection c, and gives a new file the
// reserved bytes (as Setup does for main). ATTACH holds for one connection
// only: call it from the init function of Open, so every connection of the
// pool has it.
func Attach(c *sqlite3.Conn, schema, path, vfsName string) error {
	if !schemaName.MatchString(schema) || schema == "main" || schema == "temp" {
		return ErrSchema
	}
	if err := checkVFS(vfsName); err != nil {
		return err
	}
	stmt, _, err := c.Prepare(`ATTACH DATABASE ? AS "` + schema + `"`)
	if err != nil {
		return err
	}
	defer func() { _ = stmt.Close() }()
	if err := stmt.BindText(1, fileURI(path, vfsName)); err != nil {
		return err
	}
	if err := stmt.Exec(); err != nil {
		return err
	}
	if err := setupSchema(c, schema); err != nil {
		_ = c.Exec(`DETACH DATABASE "` + schema + `"`)
		return err
	}
	return nil
}
