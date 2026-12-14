package serverkeys

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
)

// Role is a group of grants (ARCHITECTURE D45): tables with their role,
// encrypted columns the members may open, the SQL console and named
// queries. A user linked to roles gets the union of them and of its own
// grants; administration (admin, create tables, query admin) is given only
// to users.
type Role struct {
	Name        string            `json:"name"`
	Description string            `json:"description,omitempty"`
	Tables      map[string]string `json:"tables"`
	Decrypt     []string          `json:"decrypt"`
	SQL         bool              `json:"sql,omitempty"`
	Queries     []string          `json:"queries"`
}

// ErrRoleName means a role name that is not [a-z][a-z0-9_-], up to 64.
var ErrRoleName = errors.New("serverkeys: invalid role name")

var roleName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)

// CheckGroup checks the name and the table roles of r.
func CheckGroup(r Role) error {
	if !roleName.MatchString(r.Name) {
		return fmt.Errorf("%w: %q", ErrRoleName, r.Name)
	}
	for _, role := range r.Tables {
		if err := CheckRole(role); err != nil {
			return err
		}
	}
	return nil
}

// WithRoles returns the grants in force: g with the grants of each of its
// roles added (the higher table role wins). Unknown roles add nothing.
func (g Grants) WithRoles(roles map[string]Role) Grants {
	if len(g.Roles) == 0 {
		return g
	}
	out := g
	out.Tables = map[string]string{}
	for t, r := range g.Tables {
		out.Tables[t] = r
	}
	out.Decrypt = slices.Clone(g.Decrypt)
	out.Queries = slices.Clone(g.Queries)
	for _, name := range g.Roles {
		r, ok := roles[name]
		if !ok {
			continue
		}
		for t, role := range r.Tables {
			if roleRank[role] > roleRank[out.Tables[t]] {
				out.Tables[t] = role
			}
		}
		out.Decrypt = union(out.Decrypt, r.Decrypt)
		out.Queries = union(out.Queries, r.Queries)
		out.SQL = out.SQL || r.SQL
	}
	return out
}

func union(a, b []string) []string {
	for _, x := range b {
		if !slices.Contains(a, x) {
			a = append(a, x)
		}
	}
	sort.Strings(a)
	return a
}
