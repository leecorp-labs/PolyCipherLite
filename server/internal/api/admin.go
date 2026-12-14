package api

import (
	"errors"
	"net/http"
	"sort"

	"github.com/leecorp-labs/PolyCipherLite/internal/passrule"
	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"
	"github.com/leecorp-labs/PolyCipherLite/internal/unsealx"
	"github.com/leecorp-labs/PolyCipherLite/policy"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/admin"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/auth"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/instance"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/rotation"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/state"
)

// Administration (ARCHITECTURE D35, D36, D37), for sessions with the
// "admin" grant: create users and change their grants, unblock, revoke.
// Creating tables also needs only the "tables" grant, and no passphrase:
// the creator gets the delete role and the keys of the new table. The
// first passphrase of a new user travels sealed for a one-time key from
// POST /v1/admin/start (unsealx, use "pclited/admin/1", bound to the
// operation), or in plain while PCLITE_LOGIN_PLAINTEXT is on. No route
// shows or names a key. Every action is audited, refusals too, and
// refusals are strikes.

func (s *server) routeAdmin(mux *http.ServeMux) {
	s.route(mux, "GET", "/v1/routes", s.open(s.listRoutes))
	s.route(mux, "POST", "/v1/admin/start", s.open(s.adminStart))
	for _, base := range []string{"/v1", "/v1/db/{db}"} {
		s.routes(mux, base+"/tables", []methodHandler{{"GET", s.open(s.listTables)}, {"POST", s.open(s.createTable)}})
		s.route(mux, "POST", base+"/tables/{table}/rotate", s.open(s.rotateTable))
		s.routes(mux, base+"/tables/{table}/reencrypt", []methodHandler{{"GET", s.open(s.pendingValues)}, {"POST", s.open(s.reencryptTable)}})
	}
	s.routes(mux, "/v1/users", []methodHandler{{"GET", s.open(s.listUsers)}, {"POST", s.open(s.createUser)}})
	s.route(mux, "PUT", "/v1/users/{name}", s.open(s.updateUser))
	s.route(mux, "POST", "/v1/users/{name}/unblock", s.open(s.unblockUser))
	s.route(mux, "POST", "/v1/users/{name}/revoke", s.open(s.revokeUser))
}

// listRoutes answers every method and path of the API (any session).
func (s *server) listRoutes(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	if _, ok := s.authenticated(w, r, rt); !ok {
		return
	}
	out := append([]routeInfo(nil), s.registry...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Method < out[j].Method
	})
	s.reply(w, http.StatusOK, map[string]any{"routes": out})
}

// adminSession authenticates a session with the admin grant; the others get
// 403 and a strike.
func (s *server) adminSession(w http.ResponseWriter, r *http.Request, rt *state.Runtime, op string) (*auth.Session, bool) {
	sess, ok := s.authenticated(w, r, rt)
	if !ok {
		return nil, false
	}
	if !sess.Grants.Admin {
		s.record(r, sess, access{event: "admin." + op, err: errors.New("admin not granted")})
		s.strike(r, sess, "admin")
		s.fail(w, r, http.StatusForbidden, "forbidden")
		return nil, false
	}
	return sess, true
}

// tableSession authenticates a session that may create tables (grant
// "tables" or "admin"); the others get 403 and a strike.
func (s *server) tableSession(w http.ResponseWriter, r *http.Request, rt *state.Runtime) (*auth.Session, bool) {
	sess, ok := s.authenticated(w, r, rt)
	if !ok {
		return nil, false
	}
	if !sess.Grants.Admin && !sess.Grants.CreateTables {
		s.record(r, sess, access{event: "admin.table", err: errors.New("tables not granted")})
		s.strike(r, sess, "tables")
		s.fail(w, r, http.StatusForbidden, "forbidden")
		return nil, false
	}
	return sess, true
}

func (s *server) adminStart(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	if _, ok := s.adminSession(w, r, rt, "start"); !ok {
		return
	}
	id, pub, err := s.adminPool.Start()
	if err != nil {
		s.fail(w, r, http.StatusServiceUnavailable, "busy")
		return
	}
	s.reply(w, http.StatusOK, startReply(id, pub))
}

// secret is a passphrase sent by an administrator: plain, or sealed for a
// one-time key of POST /v1/admin/start.
type secret struct {
	Passphrase string           `json:"passphrase,omitempty"`
	Sealed     *exchangeRequest `json:"sealed,omitempty"`
}

var errSecret = errors.New("api: passphrase missing, invalid or not allowed in plain")

// open returns the passphrase, bound to op (the sealed form opens only for
// the operation it was sealed for).
func (s *server) openSecret(rt *state.Runtime, sec secret, op string) ([]byte, error) {
	switch {
	case sec.Sealed != nil && sec.Passphrase == "":
		m, err := sec.Sealed.message()
		if err != nil {
			return nil, errSecret
		}
		priv, ok := s.adminPool.Take(m.ID)
		if !ok {
			return nil, errSecret
		}
		p, err := unsealx.OpenFor(priv, m, unsealx.AdminInfo, op)
		if err != nil {
			return nil, errSecret
		}
		return p, nil
	case sec.Passphrase != "" && sec.Sealed == nil && s.loginPlaintext(rt):
		return []byte(sec.Passphrase), nil
	}
	return nil, errSecret
}

// tableRequest declares a table to create.
type tableRequest struct {
	Name          string `json:"name"`
	RowKey        string `json:"row_key"`
	AutoIncrement bool   `json:"auto_increment"`
	TableKey      bool   `json:"table_key"`
	Columns       []struct {
		Name       string `json:"name"`
		Encrypted  bool   `json:"encrypted"`
		Index      string `json:"index"`
		References string `json:"references"` // a table of the same database (D44)
	} `json:"columns"`
}

func (r tableRequest) table() policy.Table {
	t := policy.Table{Name: r.Name, RowKey: r.RowKey, AutoIncrement: r.AutoIncrement, TableKey: r.TableKey}
	for _, c := range r.Columns {
		t.Columns = append(t.Columns, policy.Column{Name: c.Name, Encrypted: c.Encrypted, Index: c.Index, References: c.References})
	}
	return t
}

func (s *server) createTable(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	sess, ok := s.tableSession(w, r, rt)
	if !ok {
		return
	}
	base, ok := s.database(w, r, rt)
	if !ok {
		return
	}
	var req tableRequest
	if err := decodeJSON(r.Body, &req); err != nil {
		s.fail(w, r, http.StatusBadRequest, "bad_request")
		return
	}
	err := errNotSupported
	if rt.AddTable != nil && rt.Users != nil {
		var p policy.Policy
		if p, err = rt.AddTable(r.Context(), base.Name, req.table(), sess.User); err == nil {
			rt.SetPolicy(base.Name, p)
			err = rt.Users.GrantCreator(sess.User, base.GrantKey(req.Name))
		}
	}
	s.record(r, sess, access{event: "admin.table", table: base.GrantKey(req.Name), err: err})
	if err != nil {
		s.adminFail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusCreated)
	s.encode(w, map[string]string{"database": base.Name, "table": req.Name})
}

var errNotSupported = errors.New("api: not supported by this server")

// adminErrors maps administration errors to a status and a code.
var adminErrors = []struct {
	err    error
	status int
	code   string
}{
	{errSecret, http.StatusBadRequest, "bad_secret"},
	{errNotSupported, http.StatusNotImplemented, "not_supported"},
	{instance.ErrTuning, http.StatusBadRequest, "bad_settings"},
	{admin.ErrUnknownKey, http.StatusNotFound, "unknown_key"},
	{admin.ErrUnknownRole, http.StatusBadRequest, "unknown_role"},
	{instance.ErrUnknownRole, http.StatusNotFound, "unknown_role"},
	{serverkeys.ErrRoleName, http.StatusBadRequest, "bad_role_name"},
	{admin.ErrTooManyKeys, http.StatusConflict, "too_many_keys"},
	{admin.ErrKeyName, http.StatusBadRequest, "bad_key_name"},
	{errKeySession, http.StatusForbidden, "key_session"},
	{instance.ErrDatabaseExists, http.StatusConflict, "database_exists"},
	{instance.ErrNotRemovable, http.StatusConflict, "not_removable"},
	{instance.ErrUnknownDatabase, http.StatusNotFound, "unknown_database"},
	{errConfirm, http.StatusBadRequest, "confirm_mismatch"},
	{instance.ErrDatabaseName, http.StatusBadRequest, "bad_database_name"},
	{instance.ErrTableExists, http.StatusConflict, "table_exists"},
	{rotation.ErrBusy, http.StatusConflict, "reencrypt_busy"},
	{instance.ErrUnknownTable, http.StatusNotFound, "unknown_table"},
	{instance.ErrKeysInFile, http.StatusConflict, "keys_in_file"},
	{instance.ErrNoEncrypted, http.StatusBadRequest, "no_encrypted_column"},
	{policy.ErrInvalidPolicy, http.StatusBadRequest, "bad_table"},
	{serverkeys.ErrUserExists, http.StatusConflict, "user_exists"},
	{serverkeys.ErrUserName, http.StatusBadRequest, "bad_user_name"},
	{serverkeys.ErrRole, http.StatusBadRequest, "bad_role"},
	{admin.ErrUnknownTable, http.StatusBadRequest, "unknown_table"},
	{passrule.ErrTooShort, http.StatusBadRequest, "weak_passphrase"},
	{passrule.ErrTooLong, http.StatusBadRequest, "weak_passphrase"},
	{auth.ErrNotBlocked, http.StatusConflict, "not_blocked"},
	{auth.ErrNoAccessID, http.StatusConflict, "no_access_id"},
	{errUnknownUser, http.StatusNotFound, "unknown_user"},
}

func (s *server) adminFail(w http.ResponseWriter, r *http.Request, err error) {
	for _, e := range adminErrors {
		if errors.Is(err, e.err) {
			s.fail(w, r, e.status, e.code)
			return
		}
	}
	s.fail(w, r, http.StatusInternalServerError, "internal")
}
