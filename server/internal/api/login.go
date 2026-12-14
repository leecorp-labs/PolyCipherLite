package api

import (
	"errors"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/auth"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/state"
)

// loginRequest is a login: the user and either the passphrase sealed for a
// login exchange (id, public_key, nonce, ciphertext, as in unseal), or the
// passphrase itself unless PCLITE_LOGIN_PLAINTEXT=off.
type loginRequest struct {
	User       string `json:"user"`
	Passphrase string `json:"passphrase"`
	exchangeRequest
}

// loginErrors maps auth errors to a status and a message key. Unknown users
// and wrong passphrases share one answer.
var loginErrors = []struct {
	err    error
	status int
	code   string
}{
	{auth.ErrBadLogin, http.StatusUnauthorized, "bad_login"},
	{auth.ErrLocked, http.StatusTooManyRequests, "locked"},
	{auth.ErrRateLimited, http.StatusTooManyRequests, "rate_limited"},
	{auth.ErrBusy, http.StatusServiceUnavailable, "busy"},
	{auth.ErrExchange, http.StatusBadRequest, "bad_login_exchange"},
	{auth.ErrBlocked, http.StatusForbidden, "blocked"},
	{auth.ErrRevoked, http.StatusForbidden, "revoked"},
}

// loginStart hands out a one-time key for the login exchange (stage 10d).
func (s *server) loginStart(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	id, pub, err := rt.Auth.StartLogin(remoteIP(r))
	if err != nil {
		s.loginFail(w, r, err)
		return
	}
	s.reply(w, http.StatusOK, startReply(id, pub))
}

func (s *server) login(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	var req loginRequest
	if err := decodeJSON(r.Body, &req); err != nil || req.User == "" {
		s.fail(w, r, http.StatusBadRequest, "bad_request")
		return
	}
	token, sess, err := s.loginWith(r, rt, req)
	if errors.Is(err, errBadRequest) {
		s.fail(w, r, http.StatusBadRequest, "bad_request")
		return
	}
	if errors.Is(err, errPlaintextOff) {
		s.fail(w, r, http.StatusForbidden, "login_plaintext_off")
		return
	}
	if err != nil {
		s.loginFail(w, r, err)
		return
	}
	s.reply(w, http.StatusOK, map[string]string{"token": token, "expires_at": sess.Expires().UTC().Format(time.RFC3339)})
}

var (
	errBadRequest   = errors.New("api: invalid request")
	errPlaintextOff = errors.New("api: plaintext login disabled")
)

// loginWith logs in through the exchange, or with the plain passphrase when
// the request carries one and the server allows it.
func (s *server) loginWith(r *http.Request, rt *state.Runtime, req loginRequest) (string, *auth.Session, error) {
	switch {
	case req.Passphrase != "" && req.ID != "":
		return "", nil, errBadRequest
	case req.Passphrase != "":
		if !s.loginPlaintext(rt) {
			return "", nil, errPlaintextOff
		}
		pass := []byte(req.Passphrase)
		defer clear(pass)
		return rt.Auth.Login(req.User, pass, remoteIP(r))
	}
	m, err := req.message()
	if err != nil {
		return "", nil, errBadRequest
	}
	return rt.Auth.LoginExchange(req.User, m, remoteIP(r))
}

func (s *server) loginFail(w http.ResponseWriter, r *http.Request, err error) {
	status, code := http.StatusInternalServerError, "internal"
	for _, e := range loginErrors {
		if errors.Is(err, e.err) {
			status, code = e.status, e.code
		}
	}
	s.fail(w, r, status, code)
}

func (s *server) logout(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	token, ok := bearer(r)
	if !ok || !rt.Auth.Logout(token, remoteIP(r)) {
		s.fail(w, r, http.StatusUnauthorized, "unauthorized")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) session(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	sess, ok := s.authenticated(w, r, rt)
	if !ok {
		return
	}
	s.reply(w, http.StatusOK, map[string]any{
		"user":          sess.User,
		"expires_at":    sess.Expires().UTC().Format(time.RFC3339),
		"tables":        sess.Grants.Tables,
		"decrypt":       nonNil(sess.Grants.Decrypt),
		"sql":           sess.Grants.SQL,
		"databases":     databasesOf(rt, sess),
		"queries":       sess.Grants.Queries,
		"query_admin":   sess.Grants.QueryAdmin,
		"admin":         sess.Grants.Admin,
		"create_tables": sess.Grants.Admin || sess.Grants.CreateTables,
	})
}

// authenticated returns the session of the request, or answers 401.
func (s *server) authenticated(w http.ResponseWriter, r *http.Request, rt *state.Runtime) (*auth.Session, bool) {
	if token, ok := bearer(r); ok {
		if auth.IsAPIKey(token) { // a program's API key (D47)
			if sess, err := rt.Auth.KeySession(token, remoteIP(r)); err == nil {
				return sess, true
			}
		} else if sess, ok := rt.Auth.Session(token); ok {
			return sess, true
		}
	}
	s.fail(w, r, http.StatusUnauthorized, "unauthorized")
	return nil, false
}

func bearer(r *http.Request) (string, bool) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return token, ok && token != ""
}

// remoteIP is the client address used by the login limits. X-Forwarded-For
// is trusted only from a client that presented a verified certificate (the
// reverse proxy under mTLS); anyone else could forge it to dodge the limits.
func remoteIP(r *http.Request) string {
	if r.TLS != nil && len(r.TLS.VerifiedChains) > 0 {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			first := strings.TrimSpace(strings.Split(xff, ",")[0])
			if net.ParseIP(first) != nil {
				return first
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// databasesOf lists the databases where the session has a role on at least
// one table, with those tables and roles by table name.
func databasesOf(rt *state.Runtime, sess *auth.Session) []map[string]any {
	names := rt.Names()
	out := make([]map[string]any, 0, len(names)) // [] in JSON, never null
	for _, name := range names {
		d, _ := rt.Database(name)
		tables := map[string]string{}
		for _, t := range d.Policy.Tables {
			if role := sess.Grants.Tables[d.GrantKey(t.Name)]; role != "" {
				tables[t.Name] = role
			}
		}
		if len(tables) > 0 || sess.Grants.QueryAdmin || sess.Grants.Admin || sess.Grants.CreateTables || hasQueryIn(d, sess.Grants.Queries) {
			out = append(out, map[string]any{"name": name, "default": d.Default, "tables": tables})
		}
	}
	return out
}

// hasQueryIn reports whether one of the granted queries belongs to d.
func hasQueryIn(d *state.Database, granted []string) bool {
	for _, q := range granted {
		if db, _, ok := strings.Cut(q, "."); (ok && db == d.Name) || (!ok && d.Default) {
			return true
		}
	}
	return false
}

// nonNil turns a nil list into an empty one ([] in JSON, never null).
func nonNil(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}
