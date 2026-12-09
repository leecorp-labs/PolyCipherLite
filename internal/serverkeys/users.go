package serverkeys

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/leecorp-labs/PolyCipherLite/internal/passrule"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
)

// ErrUserExists means a user with that name already has files.
var ErrUserExists = errors.New("serverkeys: user exists")

// NewUser builds the three files of a new user (pclite user add and the
// server's user administration share it, ARCHITECTURE D37): a keyring
// holding only a new X25519 private key, sealed with the user's passphrase
// and the instance pepper; the grants with a new access id and the public
// key, authenticated by the server keyring; and the envelope with the keys
// of the tables in g.Decrypt that the server keyring holds, sealed to the
// public key. opts go to the user keyring (audit observer,
// Argon2id cost).
func NewUser(server *keyring.Keyring, g Grants, passphrase []byte, opts ...keyring.Option) (keyringFile, grantsFile, envelopeFile []byte, err error) {
	if _, err := UserFile("", g.User); err != nil {
		return nil, nil, nil, err
	}
	if err := passrule.Check(passphrase, passrule.MinUser); err != nil {
		return nil, nil, nil, err
	}
	if g.ID, err = NewAccessID(); err != nil {
		return nil, nil, nil, err
	}
	pepper, err := Pepper(server)
	if err != nil {
		return nil, nil, nil, err
	}
	defer clear(pepper)
	gkey, err := GrantsKey(server)
	if err != nil {
		return nil, nil, nil, err
	}
	defer clear(gkey)
	user := keyring.New(append(opts, keyring.WithPepper(pepper))...)
	defer user.Wipe()
	if g.PublicKey, err = AddUserKey(user); err != nil {
		return nil, nil, nil, err
	}
	if grantsFile, err = SealGrants(gkey, g); err != nil {
		return nil, nil, nil, err
	}
	if envelopeFile, err = SealEnvelope(server, gkey, g); err != nil {
		return nil, nil, nil, err
	}
	keyringFile, err = user.SealWithPassphrase(passphrase)
	return keyringFile, grantsFile, envelopeFile, err
}

// WriteUser writes the files of a new user into dir (mode 0600), refusing
// a user that already has any of them. The keyring is written last: a user
// exists once its keyring does.
func WriteUser(dir, name string, keyringFile, grantsFile, envelopeFile []byte) error {
	kpath, err := UserFile(dir, name)
	if err != nil {
		return err
	}
	gpath, _ := GrantsFile(dir, name)
	epath, _ := EnvelopeFile(dir, name)
	if exists(kpath) {
		return ErrUserExists
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := writeReplace(gpath, grantsFile); err != nil {
		return err
	}
	if err := writeReplace(epath, envelopeFile); err != nil {
		return err
	}
	return writeExclusive(kpath, keyringFile)
}

// WriteGrants replaces the grants file of an existing user (mode 0600,
// through a renamed temporary file).
func WriteGrants(dir, name string, grantsFile []byte) error {
	return replaceUserFile(dir, name, GrantsFile, grantsFile)
}

// WriteEnvelope replaces the envelope file of an existing user.
func WriteEnvelope(dir, name string, envelopeFile []byte) error {
	return replaceUserFile(dir, name, EnvelopeFile, envelopeFile)
}

// WriteKeyring replaces the keyring file of an existing user.
func WriteKeyring(dir, name string, keyringFile []byte) error {
	return replaceUserFile(dir, name, UserFile, keyringFile)
}

func replaceUserFile(dir, name string, file func(string, string) (string, error), data []byte) error {
	path, err := file(dir, name)
	if err != nil {
		return err
	}
	if kpath, _ := UserFile(dir, name); !exists(kpath) {
		return os.ErrNotExist
	}
	return writeReplace(path, data)
}

// writeReplace writes path (mode 0600) through a renamed temporary file.
func writeReplace(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".user-*")
	if err != nil {
		return err
	}
	_, err = tmp.Write(data)
	if serr := tmp.Sync(); err == nil {
		err = serr
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
	}
	return err
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func writeExclusive(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- name validated by UserFile/GrantsFile
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return ErrUserExists
		}
		return err
	}
	_, err = f.Write(data)
	if serr := f.Sync(); err == nil {
		err = serr
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
