package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/aeadvfs"
	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"
)

// Restoring over a damaged database. The normal restore copies the backup
// into the open database, which needs SQLite to read the old pages: a
// damaged page stops it (errRestoreInPlace). With --replace, and the server
// stopped, the backup is checked against its anchor first; only then the
// damaged files are renamed aside (never deleted) and the backup is
// restored into a new, empty database.

var errRestoreInPlace = errors.New("pclite: restore in place failed")

// restoreSession opens the keyring and the database to restore into; with
// --replace it checks the backup and sets the current files aside first.
func (o *opts) restoreSession(ctx context.Context, want aeadvfs.Anchor) (*session, error) {
	if !o.replace {
		return o.openSession()
	}
	s, err := o.openRing()
	if err != nil {
		return nil, err
	}
	if err := o.checkBackup(ctx, s, want); err != nil {
		s.close()
		return nil, err
	}
	aside, err := setAside(o.db)
	o.audit.op("restore.set_aside", aside, err)
	if err != nil {
		s.close()
		return nil, err
	}
	if aside != "" {
		o.warn("warn.set_aside", aside)
	}
	if err := s.openDB(o.db); err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

// checkBackup verifies the backup against want, under the seal key for a
// seal-key backup.
func (o *opts) checkBackup(ctx context.Context, s *session, want aeadvfs.Anchor) error {
	vfs := s.vfs
	if _, err := os.Stat(sealedMarker(o.from)); err == nil {
		if !s.sealed() {
			return errNeedsSeal
		}
		if vfs, err = register(s.ring, serverkeys.SealedPurpose); err != nil {
			return err
		}
	}
	if _, err := os.Stat(o.from); err != nil {
		return err
	}
	backup, err := aeadvfs.Open(o.from, vfs, nil)
	if err != nil {
		return err
	}
	defer func() { _ = backup.Close() }()
	if err := aeadvfs.VerifyAnchor(ctx, backup, want); errors.Is(err, aeadvfs.ErrAnchorMismatch) {
		return aeadvfs.ErrBackupMismatch
	} else if err != nil {
		return err
	}
	return nil
}

// setAside renames the database and its journal files to
// "<db>.damaged-<UTC time>[-N][-wal|-journal|-shm]" and returns the new name
// of the database ("" when there was none). A name already used gets the
// next number: files set aside before, by a recovery broken and run again
// within the same second, are never overwritten.
func setAside(db string) (string, error) {
	if _, err := os.Stat(db); errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	base := db + ".damaged-" + time.Now().UTC().Format("20060102T150405Z")
	aside := base
	for n := 2; used(aside); n++ {
		aside = fmt.Sprintf("%s-%d", base, n)
	}
	for _, suffix := range []string{"-wal", "-journal", "-shm", ""} {
		err := os.Rename(db+suffix, aside+suffix)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
	}
	return aside, nil
}

// used reports whether any file of the database name exists.
func used(name string) bool {
	for _, suffix := range []string{"", "-wal", "-journal", "-shm"} {
		if _, err := os.Lstat(name + suffix); !errors.Is(err, os.ErrNotExist) {
			return true
		}
	}
	return false
}
