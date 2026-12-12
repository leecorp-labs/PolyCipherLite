package cli

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/aeadvfs"
	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
)

var vfsSeq atomic.Int64

// register registers a VFS for purpose in r under a fresh name.
func register(r *keyring.Keyring, purpose string) (string, error) {
	name := fmt.Sprintf("pclite-%d", vfsSeq.Add(1))
	return name, aeadvfs.Register(name, r, purpose)
}

// session is an open keyring and database.
type session struct {
	ring *keyring.Keyring
	pass []byte // keyring passphrase, kept to seal it again (keyring retire)
	vfs  string
	db   *sql.DB
}

// sealed reports whether the keyring has the seal enabled (pclited's
// server:sealed purpose, ARCHITECTURE D25).
func (s *session) sealed() bool {
	_, err := s.ring.ActiveID(serverkeys.SealedPurpose)
	return err == nil
}

// sealedMarker is written next to a backup made with the seal key.
func sealedMarker(backup string) string { return backup + ".sealed" }

func (s *session) close() {
	if s.db != nil {
		_ = s.db.Close()
	}
	s.ring.Wipe()
	clear(s.pass)
}

// openSession opens the keyring and the database of o.
func (o *opts) openSession() (*session, error) {
	s, err := o.openRing()
	if err != nil {
		return nil, err
	}
	if err := s.openDB(o.db); err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

// openRing opens the keyring and registers the VFS of o.purpose, without
// opening the database yet.
func (o *opts) openRing() (*session, error) {
	if err := o.require("keyring", o.keyring, "purpose", o.purpose, "db", o.db); err != nil {
		return nil, err
	}
	r, pass, err := o.openKeyring(o.keyring, o.env.Msg.T("prompt.passphrase"))
	if err != nil {
		return nil, err
	}
	s := &session{ring: r, pass: pass}
	if s.vfs, err = register(r, o.purpose); err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

func (s *session) openDB(path string) (err error) {
	if os.Getenv("SQLITE_TMPDIR") == "" { // the image has no /tmp; temporary files are encrypted
		_ = os.Setenv("SQLITE_TMPDIR", filepath.Dir(path))
	}
	s.db, err = aeadvfs.Open(path, s.vfs, nil)
	return err
}

// otherVFS registers the VFS of the other side of an export or import: the
// other purpose, in the other keyring file or in the session keyring.
func (o *opts) otherVFS(s *session) (string, error) {
	r := s.ring
	if o.otherKeyring != "" {
		other, pass, err := o.openKeyring(o.otherKeyring, o.env.Msg.T("prompt.other_passphrase", o.otherKeyring))
		if err != nil {
			return "", err
		}
		clear(pass)
		r = other
	}
	return register(r, o.otherPurpose)
}

func (o *opts) dbAnchorPath() string {
	if o.anchor != "" {
		return o.anchor
	}
	return o.db + ".anchor"
}

func readAnchor(path string) (aeadvfs.Anchor, error) {
	var a aeadvfs.Anchor
	text, err := os.ReadFile(path) // #nosec G304 -- anchor file chosen by the operator
	if err != nil {
		return a, err
	}
	return a, a.UnmarshalText(text)
}

func writeAnchor(path string, a aeadvfs.Anchor, mustBeNew bool) error {
	text, err := a.MarshalText()
	if err != nil {
		return err
	}
	if mustBeNew {
		return writeNew(path, text)
	}
	return replace(path, text)
}

func anchorCmd(ctx context.Context, o *opts) error {
	s, err := o.openSession()
	if err != nil {
		return err
	}
	defer s.close()
	a, err := aeadvfs.ComputeAnchor(ctx, s.db)
	o.audit.op("anchor", o.db, err)
	if err != nil {
		return err
	}
	if err := writeAnchor(o.dbAnchorPath(), a, false); err != nil {
		return err
	}
	o.say("ok.anchor_written", o.dbAnchorPath())
	return nil
}

func verifyCmd(ctx context.Context, o *opts) error {
	s, err := o.openSession()
	if err != nil {
		return err
	}
	defer s.close()
	want, err := readAnchor(o.dbAnchorPath())
	if err != nil {
		return err
	}
	err = aeadvfs.MismatchCause(aeadvfs.VerifyAnchor(ctx, s.db, want), o.dbAnchorPath())
	o.audit.op("verify", o.db, err)
	if err != nil {
		return err
	}
	o.say("ok.verified")
	return nil
}

func backupCmd(ctx context.Context, o *opts) error {
	if err := o.require("out", o.out); err != nil {
		return err
	}
	if err := refuseExisting(o.out); err != nil {
		return err
	}
	s, err := o.openSession()
	if err != nil {
		return err
	}
	defer s.close()
	if s.sealed() {
		return o.sealedBackup(ctx, s)
	}
	a, err := aeadvfs.Backup(ctx, s.db, o.out, aeadvfs.BackupOptions{VFS: s.vfs, Audit: o.audit.file})
	if err != nil {
		return err
	}
	if err := writeAnchor(o.out+".anchor", a, true); err != nil {
		return err
	}
	o.say("ok.backup", o.out, o.out+".anchor")
	return nil
}

// sealedBackup (ARCHITECTURE D25): with the seal enabled the backup is
// encrypted with the seal key instead of the database key, so restoring it
// needs the sealed keyring, opened with the sealed passphrase.
func (o *opts) sealedBackup(ctx context.Context, s *session) error {
	vfs, err := register(s.ring, serverkeys.SealedPurpose)
	if err != nil {
		return err
	}
	a, err := aeadvfs.Export(ctx, s.db, o.out, aeadvfs.ExportOptions{To: vfs, Audit: o.audit.file})
	o.audit.op("backup.sealed", o.out, err)
	if err != nil {
		return err
	}
	if err := writeAnchor(o.out+".anchor", a, true); err != nil {
		return err
	}
	if err := writeNew(sealedMarker(o.out), []byte(serverkeys.SealedPurpose+"\n")); err != nil {
		return err
	}
	o.say("ok.backup_sealed", o.out, o.out+".anchor")
	return nil
}

func restoreCmd(ctx context.Context, o *opts) error {
	if err := o.require("from", o.from); err != nil {
		return err
	}
	want, err := readAnchor(o.from + ".anchor")
	if err != nil {
		return err
	}
	// The marker says, until the new anchor is written, that a stale anchor
	// comes from this restore (aeadvfs.RestoringFile).
	marker := aeadvfs.RestoringFile(o.dbAnchorPath())
	if err := replace(marker, []byte("restore from "+o.from+" started "+time.Now().UTC().Format(time.RFC3339)+"\n")); err != nil {
		return err
	}
	changed, err := o.restore(ctx, want)
	if err == nil || !changed {
		_ = os.Remove(marker)
	}
	return err
}

// restore runs the restore; changed tells whether the database may differ
// from what its anchor says.
func (o *opts) restore(ctx context.Context, want aeadvfs.Anchor) (changed bool, err error) {
	s, err := o.restoreSession(ctx, want)
	if err != nil {
		return false, err
	}
	defer s.close()
	a, err := o.restoreInto(ctx, s, want)
	switch {
	case errors.Is(err, aeadvfs.ErrBackupMismatch):
		return o.replace, err // with --replace the files were set aside
	case err != nil && !o.replace:
		return true, fmt.Errorf("%w: %w", errRestoreInPlace, err)
	case err != nil:
		return true, err
	}
	if err := writeAnchor(o.dbAnchorPath(), a, false); err != nil {
		return true, err
	}
	o.say("ok.restored", o.dbAnchorPath())
	return true, nil
}

func (o *opts) restoreInto(ctx context.Context, s *session, want aeadvfs.Anchor) (aeadvfs.Anchor, error) {
	if _, statErr := os.Stat(sealedMarker(o.from)); statErr == nil {
		return o.sealedRestore(ctx, s, want)
	}
	return aeadvfs.Restore(ctx, s.db, o.from, want, aeadvfs.BackupOptions{VFS: s.vfs, Audit: o.audit.file})
}

// sealedRestore checks a seal-key backup against its anchor, then imports it
// into the database (re-encrypted with the database key).
func (o *opts) sealedRestore(ctx context.Context, s *session, want aeadvfs.Anchor) (a aeadvfs.Anchor, err error) {
	defer func() { o.audit.op("restore.sealed", o.from, err) }()
	if !s.sealed() {
		return a, errNeedsSeal
	}
	vfs, err := register(s.ring, serverkeys.SealedPurpose)
	if err != nil {
		return a, err
	}
	backup, err := aeadvfs.Open(o.from, vfs, nil)
	if err != nil {
		return a, err
	}
	err = aeadvfs.VerifyAnchor(ctx, backup, want)
	_ = backup.Close()
	if err != nil {
		return a, err
	}
	return aeadvfs.Import(ctx, s.db, o.from, vfs, o.audit.file)
}

// errNeedsSeal: a seal-key backup restored with a keyring without the seal.
var errNeedsSeal = errors.New("pclite: this backup was made with the seal key; use the sealed server keyring")
