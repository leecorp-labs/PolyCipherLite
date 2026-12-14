package admin

import (
	"errors"
	"time"
	"unicode/utf8"

	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"
)

// API keys of users (ARCHITECTURE D47). A user creates and revokes their
// own keys; an administrator also revokes anyone's. A key has the grants of
// its owner and follows them: its envelope is written again whenever the
// owner's grants or the table keys change.

// MaxKeys is the number of active keys a user may hold.
const MaxKeys = 20

// Errors of API keys.
var (
	ErrUnknownKey  = errors.New("admin: no API key with that id")
	ErrTooManyKeys = errors.New("admin: too many active API keys")
	ErrKeyName     = errors.New("admin: an API key needs a name of 1 to 64 characters")
)

// CreateKey creates a key for user, valid until expires (zero = never), and
// returns it with its token, shown once.
func (u *Users) CreateKey(user, name string, now, expires time.Time) (k serverkeys.APIKey, token string, err error) {
	if n := utf8.RuneCountInString(name); n < 1 || n > 64 {
		return k, "", ErrKeyName
	}
	err = u.Auth.ChangeAccess(func() error {
		g, err := u.grants(user)
		if err != nil {
			return err
		}
		active, err := u.activeKeys(user, now)
		if err != nil {
			return err
		}
		if len(active) >= MaxKeys {
			return ErrTooManyKeys
		}
		// The key's envelope holds the keys of the user's roles too (D45).
		k, token, err = serverkeys.NewAPIKey(u.Dir, u.Ring, u.GrantsKey, u.Auth.Effective(g), serverkeys.KeySpec{Name: name, Now: now, Expires: expires})
		return err
	})
	return k, token, err
}

// Keys lists the keys of owner, or of everyone when owner is "".
func (u *Users) Keys(owner string) ([]serverkeys.APIKey, error) {
	return serverkeys.ListAPIKeys(u.Dir, u.GrantsKey, owner)
}

// RevokeKey revokes key id on behalf of by; only its owner or an
// administrator may. Its sessions end at once.
func (u *Users) RevokeKey(by string, admin bool, id string) error {
	k, err := serverkeys.ReadAPIKey(u.Dir, u.GrantsKey, id)
	if err != nil || (!admin && k.Owner != by) {
		return ErrUnknownKey // another user's key is not even confirmed to exist
	}
	if err := serverkeys.RevokeAPIKey(u.Dir, u.GrantsKey, k); err != nil {
		return err
	}
	u.Auth.EndKey(id)
	return nil
}

func (u *Users) activeKeys(owner string, now time.Time) ([]serverkeys.APIKey, error) {
	all, err := u.Keys(owner)
	if err != nil {
		return nil, err
	}
	var out []serverkeys.APIKey
	for _, k := range all {
		if k.Valid(now) {
			out = append(out, k)
		}
	}
	return out, nil
}

// writeKeyEnvelopes gives every live key of g.User the keys g allows (g
// already holds the grants of the user's roles).
func (u *Users) writeKeyEnvelopes(g serverkeys.Grants) error {
	keys, err := u.activeKeys(g.User, time.Now())
	if err != nil {
		return err
	}
	var errs []error
	for _, k := range keys {
		errs = append(errs, serverkeys.WriteKeyEnvelope(u.Dir, u.Ring, u.GrantsKey, g, k))
	}
	return errors.Join(errs...)
}
