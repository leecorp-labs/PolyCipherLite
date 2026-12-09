// Package serverkeys holds what the API server and the command-line tool
// must derive the same way from the server keyring: the pepper of user
// keyrings and the names of user keyring files.
package serverkeys

import (
	"errors"
	"path/filepath"
	"regexp"

	"github.com/leecorp-labs/PolyCipherLite/keyring"
)

// PepperPurpose is the server keyring purpose whose key derives the pepper.
const PepperPurpose = "server:pepper"

// SealedPurpose marks a server keyring whose seal is enabled: from then on it
// opens only with the passphrase typed at the gate, never from a file. Being
// inside the sealed keyring, the mark cannot be removed without the passphrase.
const SealedPurpose = "server:sealed"

// MarkerFile is the file that tells pclited to start sealed for keyringFile.
func MarkerFile(keyringFile string) string { return keyringFile + ".sealed" }

const (
	pepperLabel   = "pclited/user-keyring-pepper"
	keyStoreLabel = "pclited/table-keys"
)

// Errors returned by the package.
var (
	ErrNoPepperKey = errors.New("serverkeys: server keyring has no " + PepperPurpose + " key")
	ErrUserName    = errors.New("serverkeys: invalid user name")
)

// userName: lowercase, digits and ". _ -", starting with a letter; never a
// path (no "/" or "..").
var userName = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,62}$`)

// Pepper derives the pepper of user keyrings from the server keyring.
func Pepper(server *keyring.Keyring) ([]byte, error) {
	k, err := server.Active(PepperPurpose)
	if errors.Is(err, keyring.ErrUnknownPurpose) {
		return nil, ErrNoPepperKey
	}
	if err != nil {
		return nil, err
	}
	return k.Derive(pepperLabel, keyring.MinPepperSize)
}

// KeyStoreKey derives the key that seals the keys of tables created at run
// time, kept in each database (ARCHITECTURE D37).
func KeyStoreKey(server *keyring.Keyring) ([]byte, error) {
	k, err := server.Active(PepperPurpose)
	if errors.Is(err, keyring.ErrUnknownPurpose) {
		return nil, ErrNoPepperKey
	}
	if err != nil {
		return nil, err
	}
	return k.Derive(keyStoreLabel, keyring.KeySize)
}

// UserFile returns the keyring file of user in dir, or ErrUserName.
func UserFile(dir, user string) (string, error) {
	if !userName.MatchString(user) || user == "." || user == ".." {
		return "", ErrUserName
	}
	return filepath.Join(dir, user+".keyring"), nil
}
