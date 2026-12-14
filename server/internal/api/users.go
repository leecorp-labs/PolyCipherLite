package api

import (
	"errors"
	"net/http"
	"os"

	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/state"
)

// User administration routes (ARCHITECTURE D36).

var errUnknownUser = errors.New("api: no user with that name")

// grantsRequest is what an administrator may give a user.
type grantsRequest struct {
	Tables     map[string]string `json:"tables"`
	SQL        bool              `json:"sql"`
	Queries    []string          `json:"queries"`
	QueryAdmin bool              `json:"query_admin"`
	Admin      bool              `json:"admin"`
	// CreateTables lets the user create tables; Decrypt are the tables
	// whose encrypted columns the user may open (D37).
	CreateTables bool     `json:"create_tables"`
	Decrypt      []string `json:"decrypt"`
	// Roles are the groups the user belongs to (D45).
	Roles []string `json:"roles"`
}

func (g grantsRequest) grants(user string) serverkeys.Grants {
	return serverkeys.Grants{User: user, Tables: g.Tables, SQL: g.SQL, Queries: g.Queries, QueryAdmin: g.QueryAdmin,
		Admin: g.Admin, CreateTables: g.CreateTables, Decrypt: g.Decrypt, Roles: g.Roles}
}

type newUserRequest struct {
	Name string `json:"name"`
	grantsRequest
	Passphrase secret `json:"passphrase"`
}

func (s *server) listUsers(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	if _, ok := s.adminSession(w, r, rt, "users"); !ok {
		return
	}
	if rt.Users == nil {
		s.adminFail(w, r, errNotSupported)
		return
	}
	list, err := rt.Users.List()
	if err != nil {
		s.adminFail(w, r, err)
		return
	}
	s.reply(w, http.StatusOK, map[string]any{"users": list})
}

func (s *server) createUser(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	sess, ok := s.adminSession(w, r, rt, "user")
	if !ok {
		return
	}
	var req newUserRequest
	if err := decodeJSON(r.Body, &req); err != nil {
		s.fail(w, r, http.StatusBadRequest, "bad_request")
		return
	}
	err := errNotSupported
	if rt.Users != nil {
		var pass []byte
		if pass, err = s.openSecret(rt, req.Passphrase, "user:"+req.Name); err == nil {
			err = rt.Users.Create(req.grants(req.Name), pass)
			clear(pass)
		}
	}
	s.record(r, sess, access{event: "admin.user_create", table: req.Name, err: err})
	if err != nil {
		s.adminFail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusCreated)
	s.encode(w, map[string]string{"user": req.Name})
}

func (s *server) updateUser(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	sess, ok := s.adminSession(w, r, rt, "user_grants")
	if !ok {
		return
	}
	name := r.PathValue("name")
	var req grantsRequest
	if err := decodeJSON(r.Body, &req); err != nil {
		s.fail(w, r, http.StatusBadRequest, "bad_request")
		return
	}
	err := errNotSupported
	var revoked []string
	if rt.Users != nil {
		if revoked, err = rt.Users.SetGrants(req.grants(name)); errors.Is(err, os.ErrNotExist) {
			err = errUnknownUser
		}
	}
	s.record(r, sess, access{event: "admin.user_grants", table: name, err: err})
	if err != nil {
		s.adminFail(w, r, err)
		return
	}
	// Keys the user may have copied stop opening new values (D38).
	rotated, offline, err := rotateRevoked(r.Context(), rt, revoked, sess.User)
	if err != nil {
		s.adminFail(w, r, err)
		return
	}
	s.reply(w, http.StatusOK, map[string]any{"user": name, "rotated": rotated, "rotate_offline": offline})
}

func (s *server) unblockUser(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	s.userOp(w, r, rt, "unblock", func(name string) error { return rt.Auth.Unblock(name, "api") })
}

func (s *server) revokeUser(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	s.userOp(w, r, rt, "revoke", func(name string) error { return rt.Auth.Revoke(name, "api") })
}

// userOp runs unblock or revoke (audited by the auth service too).
func (s *server) userOp(w http.ResponseWriter, r *http.Request, rt *state.Runtime, op string, fn func(string) error) {
	sess, ok := s.adminSession(w, r, rt, op)
	if !ok {
		return
	}
	name := r.PathValue("name")
	err := fn(name)
	s.record(r, sess, access{event: "admin." + op, table: name, err: err})
	if err != nil {
		s.adminFail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
