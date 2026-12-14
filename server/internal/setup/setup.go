// Package setup creates a new pclited instance from the web console
// (ARCHITECTURE D40), once, when PCLITE_WEB_SETUP is on and there is no
// server keyring yet: the server keyring, sealed for good under the unseal
// passphrase (never kept in a file), and the first administrator. Without
// PCLITE_WEB_SETUP an instance is created only with pclite, locally.
package setup

import (
	"errors"
	"os"
	"path/filepath"
	"sync"

	"github.com/leecorp-labs/PolyCipherLite/internal/passrule"
	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
)

// ErrDone means the instance already has a server keyring: setup is over.
var ErrDone = errors.New("setup: the instance is already set up")

// ErrObviousAdmin refuses an administrator called "admin": the name is one
// of the three values that open an extraction (ARCHITECTURE D46).
var ErrObviousAdmin = errors.New(`setup: choose an administrator name other than "admin"`)

// Instance is where a new instance goes.
type Instance struct {
	KeyringFile  string   // server keyring to create
	UsersDir     string   // users directory
	FilePurposes []string // file purpose of every database
	// Cost is the Argon2id cost of the new keyrings (nil = the default).
	Cost *keyring.Argon2Params

	mu sync.Mutex
}

// Needed reports whether the instance still has no server keyring.
func (i *Instance) Needed() bool {
	_, err := os.Lstat(i.KeyringFile)
	return errors.Is(err, os.ErrNotExist)
}

// checkNew refuses the obvious administrator name and a weak unseal
// passphrase.
func checkNew(unsealPass, admin []byte) error {
	if string(admin) == "admin" {
		return ErrObviousAdmin
	}
	return passrule.Check(unsealPass, passrule.MinServer)
}

// Create makes the server keyring and the administrator admin. The server
// keyring is sealed for good under unsealPass: it opens only with that
// passphrase typed, after every restart. The keyring is written last, so a
// failure on the way leaves the instance still to be set up.
func (i *Instance) Create(unsealPass, admin, adminPass []byte) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	if !i.Needed() {
		return ErrDone
	}
	if err := checkNew(unsealPass, admin); err != nil {
		return err
	}
	var opts []keyring.Option
	if i.Cost != nil {
		opts = append(opts, keyring.WithArgon2Params(*i.Cost))
	}
	ring := keyring.New(opts...)
	defer ring.Wipe()
	for _, p := range append(append([]string(nil), i.FilePurposes...), serverkeys.PepperPurpose, serverkeys.SealedPurpose) {
		if _, err := ring.Rotate(p); err != nil {
			return err
		}
	}
	g := serverkeys.Grants{User: string(admin), Tables: map[string]string{}, Admin: true, SQL: true, QueryAdmin: true, CreateTables: true}
	kf, gf, ef, err := serverkeys.NewUser(ring, g, adminPass, opts...)
	if err != nil {
		return err
	}
	sealed, err := ring.SealWithPassphrase(unsealPass)
	if err != nil {
		return err
	}
	if err := serverkeys.WriteUser(i.UsersDir, g.User, kf, gf, ef); err != nil {
		return err
	}
	if err := i.writeKeyring(sealed); err != nil {
		removeUser(i.UsersDir, g.User)
		return err
	}
	return nil
}

func (i *Instance) writeKeyring(sealed []byte) error {
	if err := os.MkdirAll(filepath.Dir(i.KeyringFile), 0o700); err != nil {
		return err
	}
	if err := writeNew(i.KeyringFile, sealed); err != nil {
		return err
	}
	return writeNew(serverkeys.MarkerFile(i.KeyringFile), []byte("sealed\n"))
}

func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- path from the operator's configuration
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return ErrDone
		}
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Sync(), f.Close())
}

// removeUser undoes the files of a user whose instance was not created.
func removeUser(dir, name string) {
	for _, file := range []func(string, string) (string, error){serverkeys.UserFile, serverkeys.GrantsFile, serverkeys.EnvelopeFile} {
		if p, err := file(dir, name); err == nil {
			_ = os.Remove(p)
		}
	}
}
