package admin

import (
	"errors"
	"fmt"
	"slices"

	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"
)

// Roles of users (ARCHITECTURE D45). A role is a group of grants kept by the
// instance; a user's grants file names the roles it belongs to. The server
// adds their grants at every login and seals their keys in the user's
// envelope and in those of the user's API keys. Changing or deleting a role
// rewrites its members' envelopes and ends their sessions; the purposes
// they lost are returned, so their tables get new keys.

// ErrUnknownRole means a user linked to a role that does not exist.
var ErrUnknownRole = errors.New("admin: no role with that name")

// Effective is what a user may do once its roles are added.
type Effective struct {
	Tables  map[string]string `json:"tables"`
	Decrypt []string          `json:"decrypt"`
	SQL     bool              `json:"sql"`
	Queries []string          `json:"queries"`
}

func (u *Users) checkRoles(g serverkeys.Grants) error {
	if len(g.Roles) == 0 {
		return nil
	}
	if u.Roles == nil {
		return ErrUnknownRole
	}
	roles := u.Roles()
	for _, name := range g.Roles {
		if _, ok := roles[name]; !ok {
			return fmt.Errorf("%w: %s", ErrUnknownRole, name)
		}
	}
	return nil
}

// CheckRoleDecrypt checks the encrypted columns a role names, as for users.
func (u *Users) CheckRoleDecrypt(r serverkeys.Role) error {
	return u.checkDecrypt(serverkeys.Grants{Decrypt: r.Decrypt})
}

// RolesChanged runs change (which saves or deletes role in the instance)
// with access to keys held, then gives every member of role its new keys
// and ends its sessions. With drop, members are also unlinked from the
// role (it was deleted). It returns the purposes some member lost.
func (u *Users) RolesChanged(role string, drop bool, change func() error) (revoked []string, err error) {
	err = u.Auth.ChangeAccess(func() error {
		members, err := u.members(role)
		if err != nil {
			return err
		}
		before := map[string][]string{}
		for _, g := range members {
			before[g.User] = serverkeys.DecryptPurposes(u.Ring, u.Auth.Effective(g))
		}
		if err := change(); err != nil {
			return err
		}
		var errs []error
		for _, g := range members {
			if drop {
				g.Roles = slices.DeleteFunc(slices.Clone(g.Roles), func(r string) bool { return r == role })
			}
			errs = append(errs, u.write(g))
			u.Auth.EndSessions(g.User, "role changed")
			revoked = append(revoked, lost(before[g.User], serverkeys.DecryptPurposes(u.Ring, u.Auth.Effective(g)))...)
		}
		return errors.Join(errs...)
	})
	slices.Sort(revoked)
	return slices.Compact(revoked), err
}

// Members lists the users linked to role.
func (u *Users) Members(role string) ([]string, error) {
	gs, err := u.members(role)
	out := []string{} // [] in JSON, never null
	for _, g := range gs {
		out = append(out, g.User)
	}
	return out, err
}

func (u *Users) members(role string) ([]serverkeys.Grants, error) {
	list, err := u.List()
	if err != nil {
		return nil, err
	}
	var out []serverkeys.Grants
	for _, in := range list {
		if !slices.Contains(in.Roles, role) {
			continue
		}
		g, err := u.grants(in.Name)
		if err != nil {
			continue // an unreadable grants file already refuses the login
		}
		out = append(out, g)
	}
	return out, nil
}

// lost returns the purposes of before that are not in after.
func lost(before, after []string) []string {
	var out []string
	for _, p := range before {
		if !slices.Contains(after, p) {
			out = append(out, p)
		}
	}
	return out
}
