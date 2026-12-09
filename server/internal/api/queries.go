package api

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/policy"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/auth"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/queries"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/state"
)

// Named queries (ARCHITECTURE D33). A query administrator (grant "queries")
// writes read-only SQL with ":name" parameters; users granted
// "query:<name>" run it by name, sending only values. The SQL may read every
// policy table of its database (the administrator decides what it returns),
// while sealed columns still open only with the caller's keys.

func (s *server) routeQueries(mux *http.ServeMux) {
	for _, base := range []string{"/v1", "/v1/db/{db}"} {
		s.routes(mux, base+"/queries", []methodHandler{{"GET", s.open(s.listQueries)}, {"POST", s.open(s.createQuery)}})
		s.routes(mux, base+"/queries/{name}", []methodHandler{
			{"GET", s.open(s.getQuery)}, {"PUT", s.open(s.updateQuery)}, {"DELETE", s.open(s.deleteQuery)},
		})
		s.route(mux, "POST", base+"/queries/{name}/run", s.open(s.runQuery))
	}
}

// queryCall is an authenticated request on the queries of one database.
type queryCall struct {
	sess *auth.Session
	base *state.Database
}

func (s *server) queryBegin(w http.ResponseWriter, r *http.Request, rt *state.Runtime) (*queryCall, bool) {
	sess, ok := s.authenticated(w, r, rt)
	if !ok {
		return nil, false
	}
	base, ok := s.database(w, r, rt)
	if !ok {
		return nil, false
	}
	return &queryCall{sess: sess, base: base}, true
}

// key is the name of a query in grants and audit records.
func (c *queryCall) key(name string) string { return c.base.GrantKey(name) }

// grant is one permission check on a named query.
type grant struct {
	ok       bool
	op, name string
}

// allowed answers 403 (a strike) unless g.ok.
func (s *server) allowed(w http.ResponseWriter, r *http.Request, c *queryCall, g grant) bool {
	if g.ok {
		return true
	}
	s.record(r, c.sess, access{event: "query." + g.op, table: "query:" + c.key(g.name), err: errors.New(g.op + " not granted")})
	s.strike(r, c.sess, "query:"+c.key(g.name))
	s.fail(w, r, http.StatusForbidden, "forbidden")
	return false
}

func (s *server) listQueries(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	c, ok := s.queryBegin(w, r, rt)
	if !ok {
		return
	}
	all, err := queries.List(r.Context(), c.base.DB)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, "internal")
		return
	}
	out := make([]queries.Query, 0, len(all))
	for _, q := range all {
		if c.sess.Grants.CanRun(c.key(q.Name)) {
			out = append(out, c.shown(q))
		}
	}
	s.reply(w, http.StatusOK, map[string]any{"queries": out, "admin": c.sess.Grants.QueryAdmin})
}

// shown hides the SQL from users who only run the query.
func (c *queryCall) shown(q queries.Query) queries.Query {
	if !c.sess.Grants.QueryAdmin {
		q.SQL = ""
	}
	return q
}

func (s *server) getQuery(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	c, ok := s.queryBegin(w, r, rt)
	name := r.PathValue("name")
	if !ok || !s.allowed(w, r, c, grant{c.sess.Grants.CanRun(c.key(name)), "get", name}) {
		return
	}
	q, err := queries.Get(r.Context(), c.base.DB, name)
	if err != nil {
		s.queryFail(w, r, err)
		return
	}
	s.reply(w, http.StatusOK, c.shown(q))
}

// queryRequest creates or changes a query. Index maps a parameter to the
// indexed encrypted column it is compared with ("<table>.<column>").
type queryRequest struct {
	Name        string            `json:"name"`
	SQL         string            `json:"sql"`
	Description string            `json:"description"`
	Index       map[string]string `json:"index"`
}

func (s *server) createQuery(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	s.saveQuery(w, r, rt, true)
}

func (s *server) updateQuery(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	s.saveQuery(w, r, rt, false)
}

func (s *server) saveQuery(w http.ResponseWriter, r *http.Request, rt *state.Runtime, create bool) {
	c, ok := s.queryBegin(w, r, rt)
	if !ok {
		return
	}
	var req queryRequest
	if err := decodeJSON(r.Body, &req); err != nil {
		s.fail(w, r, http.StatusBadRequest, "bad_request")
		return
	}
	op, status := "create", http.StatusCreated
	if !create {
		op, status, req.Name = "update", http.StatusOK, r.PathValue("name")
	}
	if !s.allowed(w, r, c, grant{c.sess.Grants.QueryAdmin, op, req.Name}) {
		return
	}
	q, err := s.validateQuery(r, c.base, req)
	if err == nil {
		save := queries.Update
		if create {
			save = queries.Create
		}
		err = save(r.Context(), c.base.DB, q, c.sess.User, time.Now())
	}
	s.record(r, c.sess, access{event: "query." + op, table: "query:" + c.key(req.Name), detail: clip(req.SQL), err: err})
	if err != nil {
		s.queryFail(w, r, err)
		return
	}
	saved, err := queries.Get(r.Context(), c.base.DB, q.Name)
	if err != nil {
		s.queryFail(w, r, err)
		return
	}
	s.reply(w, status, saved)
}

func (s *server) deleteQuery(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	c, ok := s.queryBegin(w, r, rt)
	name := r.PathValue("name")
	if !ok || !s.allowed(w, r, c, grant{c.sess.Grants.QueryAdmin, "delete", name}) {
		return
	}
	err := queries.Delete(r.Context(), c.base.DB, name)
	s.record(r, c.sess, access{event: "query.delete", table: "query:" + c.key(name), err: err})
	if err != nil {
		s.queryFail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// Errors of query validation.
var (
	errQueryText  = errors.New("api: query text empty or too long")
	errIndexParam = errors.New("api: index must name a parameter of the query and an indexed encrypted column")
)

// validateQuery checks a query before it is stored: one read-only
// statement over policy tables (same authorizer as the console), ":name"
// parameters only, and each index pointing to an indexed encrypted column.
func (s *server) validateQuery(r *http.Request, base *state.Database, req queryRequest) (queries.Query, error) {
	q := queries.Query{Name: req.Name, SQL: strings.TrimSpace(req.SQL), Description: req.Description}
	if !queries.ValidName(q.Name) {
		return q, queries.ErrName
	}
	if q.SQL == "" || len(q.SQL) > maxSQLBytes {
		return q, errQueryText
	}
	res, err := runSQL(r.Context(), base.ReadDB, policyTables(base.Policy), statement{query: q.SQL, checkOnly: true})
	if err != nil {
		return q, err
	}
	used := map[string]bool{}
	for _, name := range res.params {
		used[name] = true
		p := queries.Param{Name: name, Index: req.Index[name]}
		if p.Index != "" && !indexedColumn(base.Policy, p.Index) {
			return q, errIndexParam
		}
		q.Params = append(q.Params, p)
	}
	for name := range req.Index {
		if !used[name] {
			return q, errIndexParam
		}
	}
	return q, nil
}

// policyTables allows every policy table of the database.
func policyTables(p policy.Policy) map[string]bool {
	all := map[string]bool{}
	for _, t := range p.Tables {
		all[t.Name] = true
	}
	return all
}

func indexedColumn(p policy.Policy, ref string) bool {
	table, column, ok := strings.Cut(ref, ".")
	if t := findTable(p, table); ok && t != nil {
		for _, c := range t.Columns {
			if c.Name == column {
				return c.Encrypted && c.Index != ""
			}
		}
	}
	return false
}

// queryErrors maps query errors to a status and a code.
var queryErrors = []struct {
	err    error
	status int
	code   string
}{
	{queries.ErrNotFound, http.StatusNotFound, "unknown_query"},
	{queries.ErrExists, http.StatusConflict, "query_exists"},
	{queries.ErrName, http.StatusBadRequest, "bad_query_name"},
	{errQueryText, http.StatusBadRequest, "bad_query"},
	{errIndexParam, http.StatusBadRequest, "bad_query"},
	{errParamStyle, http.StatusBadRequest, "bad_query"},
	{errParams, http.StatusBadRequest, "bad_params"},
	{errValue, http.StatusBadRequest, "bad_value"},
	{policy.ErrNoAccess, http.StatusForbidden, "no_key"},
	{errSQLDenied, http.StatusBadRequest, "sql_denied"},
	{errSQLMultiple, http.StatusBadRequest, "sql_multiple"},
}

func (s *server) queryFail(w http.ResponseWriter, r *http.Request, err error) {
	for _, e := range queryErrors {
		if errors.Is(err, e.err) {
			s.fail(w, r, e.status, e.code)
			return
		}
	}
	s.fail(w, r, http.StatusBadRequest, "sql_error")
}
