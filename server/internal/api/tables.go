package api

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/leecorp-labs/PolyCipherLite/codec"
	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"
	"github.com/leecorp-labs/PolyCipherLite/policy"
	"github.com/ncruces/go-sqlite3"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/audit"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/auth"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/state"
)

// Table resources (stage 9d). Each request needs a session whose grants give
// the role on the table; what it can decrypt is decided by the keys in the
// session keyring (policy.ErrNoAccess otherwise). Never generic SQL.
const (
	maxFind     = 200
	defaultFind = 50
)

// The routes exist twice: under /v1/ for the default database and under
// /v1/db/{db}/ for any database of the instance (ARCHITECTURE D30).
func (s *server) routeTables(mux *http.ServeMux) {
	for _, base := range []string{"/v1", "/v1/db/{db}"} {
		s.routes(mux, base+"/tables/{table}/rows/{key}", []methodHandler{
			{"GET", s.open(s.getRow)}, {"PATCH", s.open(s.updateRow)}, {"DELETE", s.open(s.deleteRow)},
		})
		s.route(mux, "POST", base+"/tables/{table}/rows", s.open(s.insertRow))
		s.route(mux, "POST", base+"/tables/{table}/find", s.open(s.findRows))
	}
}

// database returns the database named in the path (the default one when the
// route has none), or answers 404.
func (s *server) database(w http.ResponseWriter, r *http.Request, rt *state.Runtime) (*state.Database, bool) {
	d, ok := rt.Database(r.PathValue("db"))
	if !ok {
		s.fail(w, r, http.StatusNotFound, "unknown_database")
	}
	return d, ok
}

// tableCall is one authorized request on a table.
type tableCall struct {
	sess  *auth.Session
	table policy.Table
	key   string // name of the table in grants and audit ("<db>.<table>" outside the default database)
	db    *policy.DB
	op    string
}

// begin authenticates, checks that the table exists and that the grants give
// role, and prepares the policy view of the session keyring.
func (s *server) begin(w http.ResponseWriter, r *http.Request, rt *state.Runtime, op, role string) (*tableCall, bool) {
	sess, ok := s.authenticated(w, r, rt)
	if !ok {
		return nil, false
	}
	base, ok := s.database(w, r, rt)
	if !ok {
		return nil, false
	}
	table := findTable(base.Policy, r.PathValue("table"))
	if table == nil {
		s.fail(w, r, http.StatusNotFound, "unknown_table")
		return nil, false
	}
	key := base.GrantKey(table.Name)
	if !sess.Grants.Allows(key, role) {
		s.record(r, sess, access{event: "data." + op, table: key, err: errors.New("role " + role + " not granted")})
		s.strike(r, sess, key)
		s.fail(w, r, http.StatusForbidden, "forbidden")
		return nil, false
	}
	d, err := policy.New(base.DB, base.Policy, sess.Keyring, policy.WithWriteQueue(base.Writes), policy.WithAudit(func(e policy.Event) {
		s.record(r, sess, access{event: "data." + e.Op, table: key, detail: e.Column, err: e.Err})
	}))
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, "internal")
		return nil, false
	}
	return &tableCall{sess: sess, table: *table, key: key, db: d, op: op}, true
}

func findTable(p policy.Policy, name string) *policy.Table {
	for i := range p.Tables {
		if p.Tables[i].Name == name {
			return &p.Tables[i]
		}
	}
	return nil
}

// access is one data access to audit: never values.
type access struct {
	event, table, detail string
	err                  error
}

// record writes a to the audit log, refusals and errors as security events.
func (s *server) record(r *http.Request, sess *auth.Session, a access) {
	if s.opts.Audit == nil {
		return
	}
	rec := audit.Record{Event: a.event, User: sess.User, Remote: remoteIP(r), Detail: a.table}
	if a.detail != "" {
		rec.Detail = a.table + "/" + a.detail
	}
	if a.err != nil {
		rec.Error = a.err.Error()
	}
	s.opts.Audit.Write(rec)
}

// strike counts an improper access of the session's user (ARCHITECTURE D24):
// a role or a key the user lacks. Enough strikes block the user.
func (s *server) strike(r *http.Request, sess *auth.Session, detail string) {
	if rt := s.opts.Current(); rt != nil && rt.Auth != nil {
		rt.Auth.Strike(sess.User, remoteIP(r), detail)
	}
}

// dataErrors maps library errors to a status and an error code.
var dataErrors = []struct {
	err    error
	status int
	code   string
}{
	{sql.ErrNoRows, http.StatusNotFound, "not_found"},
	{policy.ErrNoAccess, http.StatusForbidden, "no_key"},
	{policy.ErrUnknownColumn, http.StatusBadRequest, "unknown_column"},
	{policy.ErrNoRowKey, http.StatusBadRequest, "no_row_key"},
	{policy.ErrRowKeyChange, http.StatusBadRequest, "row_key_change"},
	{policy.ErrLinkTarget, http.StatusConflict, "link_target"},
	{sqlite3.CONSTRAINT_FOREIGNKEY, http.StatusConflict, "linked"}, // deleting a row others point to (D44)
	{policy.ErrNotSearchable, http.StatusBadRequest, "not_searchable"},
	{policy.ErrValueType, http.StatusBadRequest, "bad_value"},
	{errValue, http.StatusBadRequest, "bad_value"},
	{codec.ErrTampered, http.StatusInternalServerError, "integrity"},
	{codec.ErrFormat, http.StatusInternalServerError, "integrity"},
}

// done audits the call and answers its error, if any.
func (s *server) done(w http.ResponseWriter, r *http.Request, c *tableCall, key any, err error) bool {
	s.record(r, c.sess, access{event: "data." + c.op, table: c.key, detail: keyText(key), err: err})
	if err == nil {
		return true
	}
	if errors.Is(err, policy.ErrNoAccess) {
		s.strike(r, c.sess, c.key)
	}
	for _, e := range dataErrors {
		if errors.Is(err, e.err) {
			s.fail(w, r, e.status, e.code)
			return false
		}
	}
	s.fail(w, r, http.StatusInternalServerError, "internal")
	return false
}

func keyText(key any) string {
	if key == nil {
		return ""
	}
	return fmt.Sprint(key)
}

func (s *server) getRow(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	c, ok := s.begin(w, r, rt, "get", serverkeys.RoleRead)
	if !ok {
		return
	}
	key, err := keyFromPath(r.PathValue("key"), c.table)
	var row policy.Row
	if err == nil {
		row, err = c.db.Get(r.Context(), c.table.Name, key, columnsParam(r)...)
	}
	if s.done(w, r, c, key, err) {
		s.reply(w, http.StatusOK, rowToJSON(row))
	}
}

func (s *server) insertRow(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	c, ok := s.begin(w, r, rt, "insert", serverkeys.RoleWrite)
	if !ok {
		return
	}
	var in map[string]any
	var key any
	err := decodeJSON(r.Body, &in)
	if err == nil {
		var row policy.Row
		if row, err = rowFromJSON(in); err == nil {
			key, err = c.db.Insert(r.Context(), c.table.Name, row)
		}
	}
	if s.done(w, r, c, key, err) {
		s.reply(w, http.StatusCreated, map[string]any{c.table.RowKey: key})
	}
}

func (s *server) updateRow(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	c, ok := s.begin(w, r, rt, "update", serverkeys.RoleWrite)
	if !ok {
		return
	}
	var in map[string]any
	key, err := keyFromPath(r.PathValue("key"), c.table)
	if err == nil {
		err = decodeJSON(r.Body, &in)
	}
	if err == nil {
		var row policy.Row
		if row, err = rowFromJSON(in); err == nil {
			err = c.db.Update(r.Context(), c.table.Name, key, row)
		}
	}
	if s.done(w, r, c, key, err) {
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *server) deleteRow(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	c, ok := s.begin(w, r, rt, "delete", serverkeys.RoleDelete)
	if !ok {
		return
	}
	key, err := keyFromPath(r.PathValue("key"), c.table)
	if err == nil {
		err = c.db.Delete(r.Context(), c.table.Name, key)
	}
	if s.done(w, r, c, key, err) {
		w.WriteHeader(http.StatusNoContent)
	}
}

// findRequest is the body of POST /v1/tables/{table}/find.
type findRequest struct {
	Column  string   `json:"column"`
	Value   any      `json:"value"`
	Columns []string `json:"columns"`
	Limit   int      `json:"limit"`
	Cursor  string   `json:"cursor"`
}

func (s *server) findRows(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	c, ok := s.begin(w, r, rt, "find", serverkeys.RoleRead)
	if !ok {
		return
	}
	var req findRequest
	var rows []policy.Row
	err := decodeJSON(r.Body, &req)
	start, limit := 0, defaultFind
	if err == nil {
		start, limit, err = page(req)
	}
	if err == nil {
		var value any
		if value, err = fromJSON(req.Value); err == nil {
			rows, err = c.db.FindBy(r.Context(), c.table.Name, req.Column, value, req.Columns...)
		}
	}
	if !s.done(w, r, c, req.Column, err) {
		return
	}
	end := min(start+limit, len(rows))
	items := make([]map[string]any, 0, max(end-start, 0))
	for _, row := range rows[min(start, len(rows)):end] {
		items = append(items, rowToJSON(row))
	}
	body := map[string]any{"items": items}
	if end < len(rows) {
		body["next"] = encodeCursor(end)
	}
	s.reply(w, http.StatusOK, body)
}

// page validates the limit (1..maxFind, default defaultFind) and cursor.
func page(req findRequest) (start, limit int, err error) {
	limit = defaultFind
	if req.Limit != 0 {
		if req.Limit < 1 {
			return 0, 0, errValue
		}
		limit = min(req.Limit, maxFind)
	}
	start, err = decodeCursor(req.Cursor)
	return start, limit, err
}

// columnsParam reads ?columns=a,b.
func columnsParam(r *http.Request) []string {
	var cols []string
	for _, v := range r.URL.Query()["columns"] {
		for _, c := range splitComma(v) {
			if c != "" {
				cols = append(cols, c)
			}
		}
	}
	return cols
}

func splitComma(s string) []string { return strings.Split(s, ",") }
