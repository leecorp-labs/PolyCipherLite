package api

import (
	"net/http"

	"github.com/leecorp-labs/PolyCipherLite/policy"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/state"
)

// GET /v1/[db/{db}/]tables: the tables the session has a role on, with each
// column's kind (row key, plain or encrypted), its blind index and whether
// the session holds its key. It shows the structure, never data, and only
// for tables the grants already open; the web console draws it.

type columnInfo struct {
	Name       string `json:"name"`
	Kind       string `json:"kind"` // row_key, plain, encrypted
	Index      string `json:"index,omitempty"`
	Readable   bool   `json:"readable"`
	TableKey   bool   `json:"table_key,omitempty"`
	AutoIncr   bool   `json:"auto_increment,omitempty"`
	Searchable bool   `json:"searchable"`
	References string `json:"references,omitempty"` // linked table (D44)
}

type tableInfo struct {
	Name    string       `json:"name"`
	Grant   string       `json:"grant"` // the name of the table in grants ("<db>.<table>" outside the main database)
	Role    string       `json:"role"`
	Columns []columnInfo `json:"columns"`
}

func (s *server) listTables(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	sess, ok := s.authenticated(w, r, rt)
	if !ok {
		return
	}
	base, ok := s.database(w, r, rt)
	if !ok {
		return
	}
	d, err := policy.New(base.DB, base.Policy, sess.Keyring)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, "internal")
		return
	}
	all := sess.Grants.Admin && r.URL.Query().Get("all") == "1" // administrators may list every table, to grant them
	out := make([]tableInfo, 0, len(base.Policy.Tables))
	for _, t := range base.Policy.Tables {
		role := sess.Grants.Tables[base.GrantKey(t.Name)]
		if role == "" && !all {
			continue
		}
		info := tableInfo{Name: t.Name, Grant: base.GrantKey(t.Name), Role: role, Columns: []columnInfo{
			{Name: t.RowKey, Kind: "row_key", Readable: true, AutoIncr: t.AutoIncrement, Searchable: true},
		}}
		for _, c := range t.Columns {
			col := columnInfo{Name: c.Name, Kind: "plain", Readable: true, Searchable: true, References: c.References}
			if c.Encrypted {
				col = columnInfo{Name: c.Name, Kind: "encrypted", Index: c.Index, TableKey: t.TableKey,
					Readable: d.Readable(t.Name, c.Name), Searchable: c.Index != "", References: c.References}
			}
			info.Columns = append(info.Columns, col)
		}
		out = append(out, info)
	}
	s.reply(w, http.StatusOK, map[string]any{"database": base.Name, "tables": out})
}
