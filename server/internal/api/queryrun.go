package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/leecorp-labs/PolyCipherLite/policy"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/queries"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/state"
)

// runRequest runs a named query: the values of its parameters and an
// optional row limit.
type runRequest struct {
	Params map[string]any `json:"params"`
	Limit  int            `json:"limit"`
}

func (s *server) runQuery(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	c, ok := s.queryBegin(w, r, rt)
	name := r.PathValue("name")
	if !ok || !s.allowed(w, r, c, grant{c.sess.Grants.CanRun(c.key(name)), "run", name}) {
		return
	}
	q, err := queries.Get(r.Context(), c.base.DB, name)
	if err != nil {
		s.queryFail(w, r, err)
		return
	}
	var req runRequest
	if err := decodeJSON(r.Body, &req); err != nil || req.Limit < 0 {
		s.fail(w, r, http.StatusBadRequest, "bad_request")
		return
	}
	args, err := c.args(q, req.Params)
	if err == nil {
		limit := defaultSQLRow
		if req.Limit > 0 {
			limit = min(req.Limit, maxSQLRows)
		}
		var res *sqlResult
		if res, err = runSQL(r.Context(), c.base.ReadDB, policyTables(c.base.Policy), statement{query: q.SQL, args: args, limit: limit}); err == nil {
			s.record(r, c.sess, access{event: "query.run", table: "query:" + c.key(name)})
			s.reply(w, http.StatusOK, map[string]any{"columns": res.columns, "rows": decrypt(c.base, c.sess, res), "truncated": res.truncated})
			return
		}
	}
	s.record(r, c.sess, access{event: "query.run", table: "query:" + c.key(name), err: err})
	if errors.Is(err, policy.ErrNoAccess) {
		s.strike(r, c.sess, "query:"+c.key(name))
	}
	s.queryFail(w, r, err)
}

// args checks that the values match the parameters exactly, and turns the
// values of index parameters into blind indexes with the caller's key.
func (c *queryCall) args(q queries.Query, values map[string]any) (map[string]any, error) {
	if len(values) != len(q.Params) {
		return nil, errParams
	}
	out := make(map[string]any, len(values))
	var d *policy.DB
	for _, p := range q.Params {
		raw, ok := values[p.Name]
		if !ok {
			return nil, errParams
		}
		v, err := fromJSON(raw)
		if err != nil {
			return nil, err
		}
		if p.Index != "" {
			if d == nil {
				if d, err = policy.New(c.base.DB, c.base.Policy, c.sess.Keyring); err != nil {
					return nil, err
				}
			}
			table, column, _ := strings.Cut(p.Index, ".")
			if v, err = d.BlindIndex(table, column, v); err != nil {
				return nil, err
			}
		}
		out[p.Name] = v
	}
	return out, nil
}
