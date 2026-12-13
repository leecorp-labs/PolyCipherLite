package api

import (
	"net/http"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/state"
)

// Databases of the instance (ARCHITECTURE D43), for administrators:
//
//   - GET /v1/databases lists every database, the default one first;
//   - POST /v1/databases {"name": "sales"} creates one at run time, with no
//     passphrase: the server makes its file key and keeps it sealed in the
//     main database. It is usable at once under /v1/db/{name}/.
//
// Both are audited, refusals too.

func (s *server) routeDatabases(mux *http.ServeMux) {
	s.routes(mux, "/v1/databases", []methodHandler{{"GET", s.open(s.listDatabases)}, {"POST", s.open(s.createDatabase)}})
}

func (s *server) listDatabases(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	sess, ok := s.adminSession(w, r, rt, "databases.list")
	if !ok {
		return
	}
	out := []map[string]any{} // [] in JSON, never null
	for _, name := range rt.Names() {
		d, _ := rt.Database(name)
		out = append(out, map[string]any{"name": name, "default": d.Default, "tables": len(d.Policy.Tables)})
	}
	s.record(r, sess, access{event: "admin.databases.list"})
	s.reply(w, http.StatusOK, map[string]any{"databases": out})
}

func (s *server) createDatabase(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	sess, ok := s.adminSession(w, r, rt, "database")
	if !ok {
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if err := decodeJSON(r.Body, &req); err != nil {
		s.record(r, sess, access{event: "admin.database", err: err})
		s.fail(w, r, http.StatusBadRequest, "bad_request")
		return
	}
	err := errNotSupported
	if rt.CreateDatabase != nil {
		var d *state.Database
		if d, err = rt.CreateDatabase(r.Context(), req.Name, sess.User); err == nil {
			rt.AddDatabase(d)
		}
	}
	s.record(r, sess, access{event: "admin.database", detail: req.Name, err: err})
	if err != nil {
		s.adminFail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusCreated)
	s.encode(w, map[string]string{"database": req.Name})
}
