package aeadvfs

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"

	"github.com/ncruces/go-sqlite3"
	"github.com/ncruces/go-sqlite3/driver"
)

// Restoring the whole storage to an older copy cannot be told apart from an
// attack by code alone (no memory survives outside the storage). It is
// therefore a declared operation: Restore copies a backup back, re-anchors
// and reports it, in one call, so a database is never left restored but not
// re-anchored. Any other rollback fails VerifyAnchor.

// EventKind names an auditable operation of this package.
type EventKind string

// Auditable operations.
const (
	EventBackup  EventKind = "backup"
	EventRestore EventKind = "restore"
)

// Event describes one backup, restore, export or import, successful or not. It never
// carries key material.
type Event struct {
	Kind   EventKind
	Path   string // backup, export or import file
	Anchor Anchor // anchor of the copy (backup, export) or of db after restore or import
	// Insecure marks an operation with an unencrypted file (plaintext export
	// or import); audit it as a security event.
	Insecure bool
	Err      error
}

// ErrBackupMismatch means the backup file does not match the anchor recorded
// when it was made; nothing was restored.
var ErrBackupMismatch = errors.New("aeadvfs: backup does not match its anchor")

// BackupOptions configures Backup and Restore.
type BackupOptions struct {
	// VFS is the name the VFS was registered with (same keyring purpose as the
	// database).
	VFS string
	// Audit, if set, receives one Event per call.
	Audit func(Event)
}

func (o BackupOptions) audit(e Event) {
	if o.Audit != nil {
		o.Audit(e)
	}
}

func fileURI(path, vfsName string) string {
	u := url.URL{Scheme: "file", OmitHost: true, Path: path, RawQuery: "vfs=" + url.QueryEscape(vfsName)}
	return u.String()
}

// Backup copies the database to path (encrypted by the same VFS) and returns
// the anchor of the copy. Store the anchor with the backup.
func Backup(ctx context.Context, db *sql.DB, path string, opts BackupOptions) (a Anchor, err error) {
	defer func() { opts.audit(Event{Kind: EventBackup, Path: path, Anchor: a, Err: err}) }()
	if err := checkVFS(opts.VFS); err != nil { // before anything is written
		return Anchor{}, err
	}
	if err := raw(ctx, db, func(c rawConn) error { return c.Backup("main", fileURI(path, opts.VFS)) }); err != nil {
		return Anchor{}, err
	}
	return anchorOf(ctx, path, opts.VFS)
}

// Restore replaces the content of db with the backup at path, after checking
// the backup against want, and returns the new anchor of db, which replaces
// the stored one. On any error db is left unchanged.
func Restore(ctx context.Context, db *sql.DB, path string, want Anchor, opts BackupOptions) (a Anchor, err error) {
	defer func() { opts.audit(Event{Kind: EventRestore, Path: path, Anchor: a, Err: err}) }()
	if err := checkVFS(opts.VFS); err != nil {
		return Anchor{}, err
	}
	got, err := anchorOf(ctx, path, opts.VFS)
	if err != nil {
		return Anchor{}, err
	}
	if got.Pages != want.Pages || !equalMAC(got, want) {
		return Anchor{}, ErrBackupMismatch
	}
	if err := raw(ctx, db, func(c rawConn) error { return c.Restore("main", fileURI(path, opts.VFS)) }); err != nil {
		return Anchor{}, err
	}
	return ComputeAnchor(ctx, db)
}

// anchorOf opens the file at path through the VFS and computes its anchor.
func anchorOf(ctx context.Context, path, vfsName string) (Anchor, error) {
	if _, err := os.Stat(path); err != nil {
		return Anchor{}, err // never create an empty file in place of a backup
	}
	db, err := Open(path, vfsName, nil)
	if err != nil {
		return Anchor{}, err
	}
	defer func() { _ = db.Close() }()
	return ComputeAnchor(ctx, db)
}

type rawConn interface {
	Backup(srcDB, dstURI string) error
	Restore(dstDB, srcURI string) error
}

func raw(ctx context.Context, db *sql.DB, fn func(rawConn) error) error {
	return rawSQL(ctx, db, func(c *sqlite3.Conn) error { return fn(c) })
}

// rawSQL runs fn on the ncruces connection behind one connection of db.
func rawSQL(ctx context.Context, db *sql.DB, fn func(*sqlite3.Conn) error) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	return conn.Raw(func(dc any) error {
		c, ok := dc.(driver.Conn)
		if !ok {
			return errors.New("aeadvfs: not an ncruces/go-sqlite3 connection")
		}
		return fn(c.Raw())
	})
}
