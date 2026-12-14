package api

import (
	"errors"
	"net/http"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/state"
)

// API keys (ARCHITECTURE D47), for every signed-in user:
//
//   - GET /v1/api-keys lists the caller's keys (an administrator adds
//     ?user=<name> for one user, ?all=1 for everyone); never a secret;
//   - POST /v1/api-keys {"name": "...", "expires_days": 90} creates a key with
//     the caller's grants and answers its token once (0 days = never
//     expires); a session opened by an API key cannot create keys;
//   - DELETE /v1/api-keys/{id} revokes one of the caller's keys, or anyone's for
//     an administrator; its sessions end at once.
//
// A program then sends "Authorization: Bearer <token>" to every route.
// All are audited, refusals too.

var errKeySession = errors.New("api: a session opened by an API key cannot create keys")

func (s *server) routeKeys(mux *http.ServeMux) {
	s.routes(mux, "/v1/api-keys", []methodHandler{{"GET", s.open(s.listKeys)}, {"POST", s.open(s.createKey)}})
	s.route(mux, "DELETE", "/v1/api-keys/{id}", s.open(s.revokeKey))
}

type keyInfo struct {
	ID      string `json:"id"`
	Owner   string `json:"owner"`
	Name    string `json:"name"`
	Created string `json:"created"`
	Expires string `json:"expires,omitempty"`
	State   string `json:"state"` // active, expired, revoked
}

func infoOf(k serverkeys.APIKey, now time.Time) keyInfo {
	st := "active"
	switch {
	case k.Revoked:
		st = "revoked"
	case !k.Valid(now):
		st = "expired"
	}
	return keyInfo{ID: k.ID, Owner: k.Owner, Name: k.Name, Created: k.Created, Expires: k.Expires, State: st}
}

func (s *server) listKeys(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	sess, ok := s.authenticated(w, r, rt)
	if !ok {
		return
	}
	owner := sess.User
	if sess.Grants.Admin {
		if r.URL.Query().Get("all") == "1" {
			owner = ""
		} else if u := r.URL.Query().Get("user"); u != "" {
			owner = u
		}
	}
	err := errNotSupported
	out := []keyInfo{} // [] in JSON, never null
	if rt.Users != nil {
		var keys []serverkeys.APIKey
		if keys, err = rt.Users.Keys(owner); err == nil {
			now := time.Now()
			for _, k := range keys {
				out = append(out, infoOf(k, now))
			}
		}
	}
	s.record(r, sess, access{event: "apikey.list", detail: owner, err: err})
	if err != nil {
		s.adminFail(w, r, err)
		return
	}
	s.reply(w, http.StatusOK, map[string]any{"keys": out})
}

func (s *server) createKey(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	sess, ok := s.authenticated(w, r, rt)
	if !ok {
		return
	}
	var req struct {
		Name        string `json:"name"`
		ExpiresDays int    `json:"expires_days"`
	}
	err := decodeJSON(r.Body, &req)
	switch {
	case err != nil || req.ExpiresDays < 0 || req.ExpiresDays > 3650:
		s.record(r, sess, access{event: "apikey.create", err: errors.Join(err, errValue)})
		s.fail(w, r, http.StatusBadRequest, "bad_request")
		return
	case sess.APIKey != "":
		err = errKeySession
	case rt.Users == nil:
		err = errNotSupported
	}
	var k serverkeys.APIKey
	var token string
	if err == nil {
		now := time.Now()
		var expires time.Time
		if req.ExpiresDays > 0 {
			expires = now.AddDate(0, 0, req.ExpiresDays)
		}
		k, token, err = rt.Users.CreateKey(sess.User, req.Name, now, expires)
	}
	s.record(r, sess, access{event: "apikey.create", detail: k.ID, err: err})
	if err != nil {
		s.adminFail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusCreated)
	s.encode(w, map[string]any{"key": infoOf(k, time.Now()), "token": token})
}

func (s *server) revokeKey(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	sess, ok := s.authenticated(w, r, rt)
	if !ok {
		return
	}
	id := r.PathValue("id")
	err := errNotSupported
	if rt.Users != nil {
		err = rt.Users.RevokeKey(sess.User, sess.Grants.Admin, id)
	}
	s.record(r, sess, access{event: "apikey.revoke", detail: id, err: err})
	if err != nil {
		s.adminFail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
