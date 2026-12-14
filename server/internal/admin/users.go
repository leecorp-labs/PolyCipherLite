// Package admin administers the users of an open pclited instance through
// the API (ARCHITECTURE D36, D37): it lists them, creates them, and changes
// their grants. Keys are never named: the tables a user may decrypt decide
// the user's envelope, sealed again from the server keyring at each change.
// Unblock and revoke stay in the auth service; the API calls both.
package admin

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"
	"github.com/leecorp-labs/PolyCipherLite/keyring"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/auth"
)

// ErrUnknownTable means a decrypt grant names no encrypted column the
// server keyring has keys for.
var ErrUnknownTable = errors.New("admin: no encrypted column by that name")

// Users works on the users directory of the instance.
type Users struct {
	Dir       string
	Ring      *keyring.Keyring // server keyring of the open instance
	GrantsKey []byte
	Auth      *auth.Service
	Cost      *keyring.Argon2Params // Argon2id cost of new user keyrings (nil = default)
	// Roles returns the roles of the instance (D45); nil = no roles.
	Roles func() map[string]serverkeys.Role
}

// Info describes one user: never keys.
type Info struct {
	Name    string            `json:"name"`
	Tables  map[string]string `json:"tables"`
	SQL     bool              `json:"sql"`
	Queries []string          `json:"queries"`
	QAdmin  bool              `json:"query_admin"`
	Admin   bool              `json:"admin"`
	Creates bool              `json:"create_tables"`
	Decrypt []string          `json:"decrypt"`   // the encrypted columns the user may open, never key names
	Roles   []string          `json:"roles"`     // groups the user belongs to (D45)
	InForce *Effective        `json:"effective"` // own grants plus those of the roles
	Blocked bool              `json:"blocked"`
	Revoked bool              `json:"revoked"`
	Broken  bool              `json:"broken,omitempty"` // grants file altered or missing
}

// List returns every user, by name.
func (u *Users) List() ([]Info, error) {
	matches, err := filepath.Glob(filepath.Join(u.Dir, "*.keyring"))
	if err != nil {
		return nil, err
	}
	out := make([]Info, 0, len(matches))
	for _, m := range matches {
		name := strings.TrimSuffix(filepath.Base(m), ".keyring")
		if _, err := serverkeys.UserFile(u.Dir, name); err != nil {
			continue
		}
		out = append(out, u.info(name))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (u *Users) info(name string) Info {
	in := Info{Name: name, Tables: map[string]string{}, Queries: []string{}, Decrypt: []string{}, Roles: []string{}, Blocked: u.Auth.Blocked(name)}
	g, err := u.grants(name)
	if err != nil {
		in.Broken = true
		return in
	}
	if g.Tables != nil {
		in.Tables = g.Tables
	}
	if g.Queries != nil {
		in.Queries = g.Queries
	}
	if g.Decrypt != nil {
		in.Decrypt = g.Decrypt
	}
	if g.Roles != nil {
		in.Roles = g.Roles
	}
	eff := u.Auth.Effective(g)
	in.InForce = &Effective{Tables: eff.Tables, Decrypt: eff.Decrypt, SQL: eff.SQL, Queries: eff.Queries}
	in.Creates = g.CreateTables
	in.SQL, in.QAdmin, in.Admin, in.Revoked = g.SQL, g.QueryAdmin, g.Admin, u.Auth.Revoked(g.ID)
	return in
}

func (u *Users) grants(name string) (serverkeys.Grants, error) {
	path, err := serverkeys.GrantsFile(u.Dir, name)
	if err != nil {
		return serverkeys.Grants{}, err
	}
	data, err := os.ReadFile(path) // #nosec G304 -- name validated by GrantsFile
	if err != nil {
		return serverkeys.Grants{}, err
	}
	return serverkeys.OpenGrants(u.GrantsKey, name, data)
}

// checkDecrypt refuses a decrypt grant that opens nothing.
func (u *Users) checkDecrypt(g serverkeys.Grants) error {
	for _, t := range g.Decrypt {
		if len(serverkeys.DecryptPurposes(u.Ring, serverkeys.Grants{Decrypt: []string{t}})) == 0 {
			return ErrUnknownTable
		}
	}
	return nil
}

// Create writes a new user with the given grants (a new access id), its
// keyring sealed with passphrase (at least 16 characters) and its envelope
// holding the keys of the tables in g.Decrypt.
func (u *Users) Create(g serverkeys.Grants, passphrase []byte) error {
	if err := u.checkDecrypt(g); err != nil {
		return err
	}
	if err := u.checkRoles(g); err != nil {
		return err
	}
	var opts []keyring.Option
	if u.Cost != nil {
		opts = append(opts, keyring.WithArgon2Params(*u.Cost))
	}
	kf, gf, ef, err := serverkeys.NewUser(u.Ring, g, passphrase, opts...)
	if err != nil {
		return err
	}
	if err := serverkeys.WriteUser(u.Dir, g.User, kf, gf, ef); err != nil || len(g.Roles) == 0 {
		return err
	}
	written, err := u.grants(g.User) // with its public key: the envelope gets the roles' keys too
	if err != nil {
		return err
	}
	return u.writeEnvelope(written)
}

// SetGrants replaces the grants of an existing user, keeping its access id
// and public key, seals its envelope again for the new grants, and ends its
// sessions so the new grants apply at the next login. A user made before
// D37 gets its envelope at its next login. It returns the purposes the user
// held and no longer may decrypt: rotate them so copies of their keys stop
// opening new values (D38).
func (u *Users) SetGrants(g serverkeys.Grants) (revoked []string, err error) {
	err = u.Auth.ChangeAccess(func() error {
		revoked, err = u.setGrants(g)
		return err
	})
	return revoked, err
}

func (u *Users) setGrants(g serverkeys.Grants) (revoked []string, err error) {
	if err := u.checkDecrypt(g); err != nil {
		return nil, err
	}
	if err := u.checkRoles(g); err != nil {
		return nil, err
	}
	old, err := u.grants(g.User)
	if err != nil {
		return nil, err
	}
	g.ID, g.PublicKey = old.ID, old.PublicKey
	if err := u.write(g); err != nil {
		return nil, err
	}
	u.Auth.EndSessions(g.User, "grants changed")
	return lost(serverkeys.DecryptPurposes(u.Ring, u.Auth.Effective(old)), serverkeys.DecryptPurposes(u.Ring, u.Auth.Effective(g))), nil
}

// KeysChanged gives every user who may decrypt one of purposes the newest
// keys (after a rotation, D38): live sessions first, in memory, so no
// session meets values under a key it lacks; then the envelopes. Users made
// before D37 get them at their next login.
func (u *Users) KeysChanged(purposes []string) error {
	changed := map[string]bool{}
	for _, p := range purposes {
		changed[p] = true
	}
	return u.Auth.ChangeAccess(func() error {
		list, err := u.List()
		if err != nil {
			return err
		}
		var errs []error
		var users []serverkeys.Grants
		for _, in := range list {
			g, err := u.grants(in.Name)
			if err != nil || !anyIn(serverkeys.DecryptPurposes(u.Ring, u.Auth.Effective(g)), changed) {
				continue // an unreadable grants file already refuses the login
			}
			users = append(users, g)
		}
		// Every session of every user in one pass, before anyone can write
		// with the new key: a reader never meets a value under a key it lacks.
		inForce := make([]serverkeys.Grants, len(users))
		for i, g := range users {
			inForce[i] = u.Auth.Effective(g)
		}
		errs = append(errs, u.Auth.RefreshAll(inForce, u.Ring))
		for _, g := range users {
			errs = append(errs, u.writeEnvelope(g))
		}
		return errors.Join(errs...)
	})
}

func anyIn(list []string, set map[string]bool) bool {
	for _, p := range list {
		if set[p] {
			return true
		}
	}
	return false
}

// GrantCreator gives the creator of a table the delete role and the keys of
// that table, in its files and its live sessions.
func (u *Users) GrantCreator(user, table string) error {
	return u.Auth.ChangeAccess(func() error { return u.grantCreator(user, table) })
}

func (u *Users) grantCreator(user, table string) error {
	g, err := u.grants(user)
	if err != nil {
		return err
	}
	if g.Tables == nil {
		g.Tables = map[string]string{}
	}
	g.Tables[table] = serverkeys.RoleDelete
	if len(serverkeys.DecryptPurposes(u.Ring, serverkeys.Grants{Decrypt: []string{table}})) > 0 && !g.CanDecrypt(table) {
		g.Decrypt = append(g.Decrypt, table)
	}
	if err := u.write(g); err != nil {
		return err
	}
	return u.Auth.Refresh(user, u.Auth.Effective(g), u.Ring)
}

// write stores the grants and, when the user has a public key, the
// envelope sealed for them. The envelope goes first: the grants never
// promise keys the envelope lacks.
func (u *Users) write(g serverkeys.Grants) error {
	if err := u.writeEnvelope(g); err != nil {
		return err
	}
	data, err := serverkeys.SealGrants(u.GrantsKey, g)
	if err != nil {
		return err
	}
	return serverkeys.WriteGrants(u.Dir, g.User, data)
}

// writeEnvelope writes the envelope of g.User (once it has a public key)
// and those of its API keys (D47).
func (u *Users) writeEnvelope(g serverkeys.Grants) error {
	g = u.Auth.Effective(g) // the keys of the roles too (D45)
	if len(g.PublicKey) > 0 {
		ef, err := serverkeys.SealEnvelope(u.Ring, u.GrantsKey, g)
		if err != nil {
			return err
		}
		if err := serverkeys.WriteEnvelope(u.Dir, g.User, ef); err != nil {
			return err
		}
	}
	return u.writeKeyEnvelopes(g)
}
