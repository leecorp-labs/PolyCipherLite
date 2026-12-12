package aeadvfs

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"

	"github.com/ncruces/go-sqlite3"
	"github.com/ncruces/go-sqlite3/driver"
)

// Export and import move a database between formats: from this VFS to
// another registration (another keyring purpose, i.e. a re-key), to plain
// SQLite, or the reverse. They copy pages with SQLite's online backup API.
// Values sealed by codec stay sealed: only the file layer changes.

// More auditable operations.
const (
	EventExport EventKind = "export"
	EventImport EventKind = "import"
)

// ErrPlaintextRefused means an export to plain SQLite was asked without
// ExportOptions.AllowPlaintext.
var ErrPlaintextRefused = errors.New("aeadvfs: plaintext export refused (AllowPlaintext not set)")

// ExportOptions configures Export.
type ExportOptions struct {
	// To is the VFS registration of the target file. Empty means plain
	// SQLite: an unencrypted file, allowed only with AllowPlaintext.
	To string
	// AllowPlaintext explicitly accepts an unencrypted target. The export is
	// then audited with Event.Insecure set.
	AllowPlaintext bool
	// Audit, if set, receives one Event per call.
	Audit func(Event)
}

// Export copies db into a new file at path, encrypted by the VFS opts.To,
// and returns the anchor of the copy (zero for a plaintext copy). The target
// must not exist.
func Export(ctx context.Context, db *sql.DB, path string, opts ExportOptions) (a Anchor, err error) {
	insecure := opts.To == ""
	defer func() {
		if opts.Audit != nil {
			opts.Audit(Event{Kind: EventExport, Path: path, Anchor: a, Insecure: insecure, Err: err})
		}
	}()
	if insecure && !opts.AllowPlaintext {
		return Anchor{}, ErrPlaintextRefused
	}
	if !insecure {
		if err := checkVFS(opts.To); err != nil {
			return Anchor{}, err
		}
	}
	if _, err := os.Stat(path); err == nil {
		return Anchor{}, os.ErrExist
	}
	if err := raw(ctx, db, func(c rawConn) error { return c.Backup("main", targetURI(path, opts.To)) }); err != nil {
		return Anchor{}, err
	}
	if insecure {
		return Anchor{}, nil
	}
	return anchorOf(ctx, path, opts.To)
}

// Import replaces the content of db with the file at path, read through the
// VFS from ("" for plain SQLite), and returns the new anchor of db. Use it
// to bring an existing plain database, or one exported under another key,
// into this VFS. Like Restore, it needs exclusive use of db.
func Import(ctx context.Context, db *sql.DB, path, from string, audit func(Event)) (a Anchor, err error) {
	defer func() {
		if audit != nil {
			audit(Event{Kind: EventImport, Path: path, Anchor: a, Insecure: from == "", Err: err})
		}
	}()
	if _, err := os.Stat(path); err != nil {
		return Anchor{}, err
	}
	src := path
	if from == "" {
		// A plain file has no reserved bytes; convert a temporary copy.
		tmp, cleanup, err := withLayout(ctx, path)
		if err != nil {
			return Anchor{}, err
		}
		defer cleanup()
		src = tmp
	}
	if err := raw(ctx, db, func(c rawConn) error { return c.Restore("main", targetURI(src, from)) }); err != nil {
		return Anchor{}, err
	}
	return ComputeAnchor(ctx, db)
}

// withLayout copies the plain database at path to a temporary file next to
// it and rewrites the copy with PageSize and ReserveBytes. The source is not
// modified. cleanup removes the copy.
func withLayout(ctx context.Context, path string) (tmp string, cleanup func(), err error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- path is the import source chosen by the caller
	if err != nil {
		return "", nil, err
	}
	f, err := os.CreateTemp(filepath.Dir(path), "pcl-import-*.db")
	if err != nil {
		return "", nil, err
	}
	tmp = f.Name()
	cleanup = func() { _ = os.Remove(tmp); _ = os.Remove(tmp + "-journal") }
	_, err = f.Write(raw)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = convertLayout(ctx, tmp)
	}
	if err != nil {
		cleanup()
		return "", nil, err
	}
	return tmp, cleanup, nil
}

// convertLayout sets the page size and reserved bytes of a plain file.
func convertLayout(ctx context.Context, path string) error {
	db, err := driver.Open(targetURI(path, ""))
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	return rawSQL(ctx, db, func(c *sqlite3.Conn) error {
		if err := c.Exec(`PRAGMA page_size=4096`); err != nil {
			return err
		}
		if _, err := c.FileControl("main", sqlite3.FCNTL_RESERVE_BYTES, ReserveBytes); err != nil {
			return err
		}
		return c.Exec(`VACUUM`)
	})
}

// targetURI is a file URI through vfsName, or the default VFS when empty.
func targetURI(path, vfsName string) string {
	if vfsName == "" {
		u := url.URL{Scheme: "file", OmitHost: true, Path: path}
		return u.String()
	}
	return fileURI(path, vfsName)
}
