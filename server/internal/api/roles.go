package api

import (
	"net/http"
	"sort"

	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/auth"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/state"
)

// Roles (ARCHITECTURE D45), for administrators:
//
//   - GET /v1/roles lists every role with its members;
//   - PUT /v1/roles/{name} creates or replaces a role: tables with their
//     role ("<table>" in the main database, "<db>.<table>" in the others),
//     encrypted columns (decrypt), sql and named queries. Members get the
//     change at once; their sessions end;
//   - DELETE /v1/roles/{name} removes it and unlinks its members.
//
// Columns a member can no longer open get new keys, as when a user's own
// grants are reduced (rotated, rotate_offline). Users are linked with the
// "roles" list of POST /v1/users and PUT /v1/users/{name}. All audited.

func (s *server) routeRoles(mux *http.ServeMux) {
	s.route(mux, "GET", "/v1/roles", s.open(s.listRoles))
	s.routes(mux, "/v1/roles/{name}", []methodHandler{{"PUT", s.open(s.putRole)}, {"DELETE", s.open(s.deleteRole)}})
}

type roleInfo struct {
	serverkeys.Role
	Members []string `json:"members"`
}

func (s *server) listRoles(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	sess, ok := s.adminSession(w, r, rt, "roles")
	if !ok {
		return
	}
	if rt.Roles == nil || rt.Users == nil {
		s.adminFail(w, r, errNotSupported)
		return
	}
	out := []roleInfo{} // [] in JSON, never null
	for _, role := range rt.Roles.Roles() {
		members, err := rt.Users.Members(role.Name)
		if err != nil {
			s.adminFail(w, r, err)
			return
		}
		out = append(out, roleInfo{Role: role, Members: members})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	s.record(r, sess, access{event: "admin.roles"})
	s.reply(w, http.StatusOK, map[string]any{"roles": out})
}

func (s *server) putRole(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	sess, ok := s.adminSession(w, r, rt, "role")
	if !ok {
		return
	}
	var req struct {
		Description string            `json:"description"`
		Tables      map[string]string `json:"tables"`
		Decrypt     []string          `json:"decrypt"`
		SQL         bool              `json:"sql"`
		Queries     []string          `json:"queries"`
	}
	if err := decodeJSON(r.Body, &req); err != nil {
		s.record(r, sess, access{event: "admin.role", err: err})
		s.fail(w, r, http.StatusBadRequest, "bad_request")
		return
	}
	role := serverkeys.Role{Name: r.PathValue("name"), Description: req.Description, Tables: req.Tables,
		Decrypt: nonNil(req.Decrypt), SQL: req.SQL, Queries: nonNil(req.Queries)}
	s.changeRoles(w, r, rt, sess, roleChange{name: role.Name, apply: func() error {
		if err := serverkeys.CheckGroup(role); err != nil {
			return err
		}
		if err := rt.Users.CheckRoleDecrypt(role); err != nil {
			return err
		}
		return rt.Roles.SaveRole(r.Context(), role, sess.User)
	}})
}

func (s *server) deleteRole(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	sess, ok := s.adminSession(w, r, rt, "role_delete")
	if !ok {
		return
	}
	name := r.PathValue("name")
	s.changeRoles(w, r, rt, sess, roleChange{name: name, drop: true, apply: func() error { return rt.Roles.DeleteRole(r.Context(), name) }})
}

// roleChange is one change of a role: apply saves or deletes it; drop
// unlinks its members (deleted).
type roleChange struct {
	name  string
	drop  bool
	apply func() error
}

// changeRoles applies a change of role to its members, audits it and
// rotates the tables whose keys some member lost.
func (s *server) changeRoles(w http.ResponseWriter, r *http.Request, rt *state.Runtime, sess *auth.Session, c roleChange) {
	event, name := "admin.role", c.name
	if c.drop {
		event = "admin.role_delete"
	}
	var revoked []string
	err := errNotSupported
	if rt.Roles != nil && rt.Users != nil {
		revoked, err = rt.Users.RolesChanged(name, c.drop, c.apply)
	}
	s.record(r, sess, access{event: event, detail: name, err: err})
	if err != nil {
		s.adminFail(w, r, err)
		return
	}
	rotated, offline, err := rotateRevoked(r.Context(), rt, revoked, sess.User)
	if err != nil {
		s.adminFail(w, r, err)
		return
	}
	s.reply(w, http.StatusOK, map[string]any{"role": name, "rotated": rotated, "rotate_offline": offline})
}
