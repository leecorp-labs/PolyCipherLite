// Package passrule holds the length rule of new passphrases. The server's
// secrets (the server keyring, its passphrase file, the sealed passphrase)
// protect files that can be copied and attacked offline, so they need more
// than the passphrases of users, whose keyrings also need the instance
// pepper. Length counts characters, not bytes; any character is allowed and
// no mix of kinds is required. Existing passphrases are never checked: they
// keep opening.
package passrule

import (
	"errors"
	"fmt"
	"unicode/utf8"
)

// Lengths, in characters.
const (
	MinServer = 24  // server keyring, passphrase file, sealed passphrase
	MinUser   = 16  // user keyrings
	Max       = 512 // any passphrase (bounds the work of every derivation)
)

// Errors of Check; use errors.Is.
var (
	ErrTooShort = errors.New("passrule: passphrase too short")
	ErrTooLong  = errors.New("passrule: passphrase too long")
)

// Check refuses a new passphrase shorter than minimum or longer than Max.
func Check(passphrase []byte, minimum int) error {
	n := utf8.RuneCount(passphrase)
	switch {
	case n < minimum:
		return fmt.Errorf("%w: %d characters, at least %d", ErrTooShort, n, minimum)
	case n > Max:
		return fmt.Errorf("%w: %d characters, at most %d", ErrTooLong, n, Max)
	}
	return nil
}
