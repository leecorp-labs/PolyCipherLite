package api

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"
	"github.com/leecorp-labs/PolyCipherLite/policy"
	"github.com/ncruces/go-sqlite3"
	"github.com/ncruces/go-sqlite3/driver"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/auth"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/state"
)

// Read-only SQL console (stage 9e, user decision 2026-11-30). One SELECT per
// request on the query_only pool; an SQLite authorizer allows only reading
// the tables the session has read on and a list of plain functions. Sealed
// columns are decrypted after SQL, outside SQLite, with the session keyring,
// when the result also carries the row key of their table.
const (
	maxSQLBytes   = 8 << 10
	maxSQLRows    = 1000
	defaultSQLRow = 100
	sqlTimeout    = 5 * time.Second
	auditSQLBytes = 2000
)

var (
	errSQLDenied   = errors.New("api: statement not allowed in the console")
	errSQLTable    = errors.New("api: table not granted") // also errSQLDenied; a strike (ARCHITECTURE D24)
	errSQLMultiple = errors.New("api: one statement per request")
)

// sqlFunctions are the functions the console allows.
var sqlFunctions = map[string]bool{
	"count": true, "sum": true, "total": true, "avg": true, "min": true, "max": true, "group_concat": true,
	"length": true, "lower": true, "upper": true, "trim": true, "ltrim": true, "rtrim": true,
	"substr": true, "substring": true, "replace": true, "instr": true, "like": true, "glob": true,
	"coalesce": true, "ifnull": true, "nullif": true, "iif": true, "abs": true, "round": true,
	"typeof": true, "hex": true, "printf": true, "format": true,
	"date": true, "time": true, "datetime": true, "julianday": true, "strftime": true, "unixepoch": true,
}

// denial records what the authorizer refused. SQLite reports a denied
// function as a plain SQL error, not SQLITE_AUTH, so callers check it.
type denial struct {
	any   bool
	table string // first table read without a grant (a strike, P10)
}

// authorizer allows SELECT, CTEs, reads of the allowed tables and the listed
// functions; everything else (writes, PRAGMA, ATTACH, schema tables...) is
// denied and recorded in d.
func authorizer(allowed map[string]bool, d *denial) func(sqlite3.AuthorizerActionCode, string, string, string, string) sqlite3.AuthorizerReturnCode {
	return func(action sqlite3.AuthorizerActionCode, third, fourth, _, _ string) sqlite3.AuthorizerReturnCode {
		switch {
		case action == sqlite3.AUTH_SELECT || action == sqlite3.AUTH_RECURSIVE:
			return sqlite3.AUTH_OK
		case action == sqlite3.AUTH_READ && allowed[third]:
			return sqlite3.AUTH_OK
		case action == sqlite3.AUTH_FUNCTION && sqlFunctions[strings.ToLower(fourth)]:
			return sqlite3.AUTH_OK
		}
		d.any = true
		if action == sqlite3.AUTH_READ && d.table == "" {
			d.table = third
		}
		return sqlite3.AUTH_DENY
	}
}

type sqlRequest struct {
	Query string `json:"query"`
	Limit int    `json:"limit"`
}

// sqlResult is the raw result: column names, origins and rows.
type sqlResult struct {
	columns   []string
	tables    []string // origin table of each column ("" for expressions)
	origins   []string // origin column of each column
	rows      [][]any
	truncated bool
	params    []string // checkOnly: the ":name" parameters, in order
}

func (s *server) sqlQuery(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	sess, ok := s.authenticated(w, r, rt)
	if !ok {
		return
	}
	req, err := readSQLRequest(r)
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, "bad_value")
		return
	}
	if !sess.Grants.SQL {
		s.record(r, sess, access{event: "sql.query", detail: clip(req.Query), err: errors.New("sql not granted")})
		s.strike(r, sess, "sql")
		s.fail(w, r, http.StatusForbidden, "forbidden")
		return
	}
	base, ok := s.database(w, r, rt)
	if !ok {
		return
	}
	limit := defaultSQLRow
	if req.Limit > 0 {
		limit = min(req.Limit, maxSQLRows)
	}
	res, err := runSQL(r.Context(), base.ReadDB, allowedTables(base, sess), statement{query: req.Query, limit: limit})
	s.record(r, sess, access{event: "sql.query", detail: clip(req.Query), err: err})
	if errors.Is(err, errSQLTable) {
		s.strike(r, sess, "sql")
	}
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, sqlErrorCode(err))
		return
	}
	s.reply(w, http.StatusOK, map[string]any{"columns": res.columns, "rows": decrypt(base, sess, res), "truncated": res.truncated})
}

// readSQLRequest decodes and bounds the request.
func readSQLRequest(r *http.Request) (sqlRequest, error) {
	var req sqlRequest
	if err := decodeJSON(r.Body, &req); err != nil {
		return req, err
	}
	if strings.TrimSpace(req.Query) == "" || len(req.Query) > maxSQLBytes || req.Limit < 0 {
		return req, errValue
	}
	return req, nil
}

// sqlErrorCode names a console failure.
func sqlErrorCode(err error) string {
	switch {
	case errors.Is(err, errSQLDenied):
		return "sql_denied"
	case errors.Is(err, errSQLMultiple):
		return "sql_multiple"
	}
	return "sql_error"
}

// allowedTables are the policy tables of the database the session has read
// on.
func allowedTables(d *state.Database, sess *auth.Session) map[string]bool {
	allowed := map[string]bool{}
	for _, t := range d.Policy.Tables {
		if sess.Grants.Allows(d.GrantKey(t.Name), serverkeys.RoleRead) {
			allowed[t.Name] = true
		}
	}
	return allowed
}

// statement is what runSQL runs: the SQL, the values of its ":name"
// parameters (named queries), the row limit, or only a check that returns
// the parameter names without running (named query validation).
type statement struct {
	query     string
	args      map[string]any
	limit     int
	checkOnly bool
}

// runSQL prepares and steps one read-only statement under the authorizer
// and the time limit.
func runSQL(ctx context.Context, ro *sql.DB, allowed map[string]bool, st statement) (*sqlResult, error) {
	ctx, cancel := context.WithTimeout(ctx, sqlTimeout)
	defer cancel()
	conn, err := ro.Conn(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	var res *sqlResult
	err = conn.Raw(func(dc any) error {
		c := dc.(driver.Conn).Raw()
		var d denial
		if err := c.SetAuthorizer(authorizer(allowed, &d)); err != nil {
			return err
		}
		defer func() { _ = c.SetAuthorizer(nil) }()
		old := c.SetInterrupt(ctx)
		defer c.SetInterrupt(old)
		var err error
		res, err = step(c, st)
		switch {
		case err != nil && d.table != "":
			return fmt.Errorf("%w: %w %s: %w", errSQLDenied, errSQLTable, d.table, err)
		case err != nil && d.any:
			return fmt.Errorf("%w: %w", errSQLDenied, err)
		}
		return err
	})
	return res, err
}

func step(c *sqlite3.Conn, st statement) (*sqlResult, error) {
	stmt, tail, err := c.Prepare(st.query)
	if err != nil {
		return nil, err
	}
	defer func() { _ = stmt.Close() }()
	if strings.TrimSpace(strings.TrimRight(strings.TrimSpace(tail), ";")) != "" {
		return nil, errSQLMultiple
	}
	if !stmt.ReadOnly() {
		return nil, errSQLDenied
	}
	if st.checkOnly {
		names, err := paramNames(stmt)
		return &sqlResult{params: names}, err
	}
	if err := bindArgs(stmt, st.args); err != nil {
		return nil, err
	}
	limit := st.limit
	n := stmt.ColumnCount()
	res := &sqlResult{columns: make([]string, n), tables: make([]string, n), origins: make([]string, n)}
	for i := range n {
		res.columns[i], res.tables[i], res.origins[i] = stmt.ColumnName(i), stmt.ColumnTableName(i), stmt.ColumnOriginName(i)
	}
	for stmt.Step() {
		if len(res.rows) == limit {
			res.truncated = true
			break
		}
		row := make([]any, n)
		for i := range n {
			row[i] = cell(stmt, i)
		}
		res.rows = append(res.rows, row)
	}
	return res, stmt.Err()
}

func cell(stmt *sqlite3.Stmt, i int) any {
	switch stmt.ColumnType(i) {
	case sqlite3.INTEGER:
		return stmt.ColumnInt64(i)
	case sqlite3.FLOAT:
		return stmt.ColumnFloat(i)
	case sqlite3.TEXT:
		return stmt.ColumnText(i)
	case sqlite3.BLOB:
		return stmt.ColumnBlob(i, nil)
	}
	return nil
}

// encryptedCell marks a sealed value the session cannot show: no key, or no
// row key in the result to bind it to its row.
var encryptedCell = map[string]bool{"encrypted": true}

// decrypt opens the sealed cells it can and converts the others for JSON.
func decrypt(base *state.Database, sess *auth.Session, res *sqlResult) [][]any {
	d, err := policy.New(base.DB, base.Policy, sess.Keyring)
	keyCol := rowKeyColumns(base.Policy, res)
	out := make([][]any, len(res.rows))
	for r, row := range res.rows {
		out[r] = make([]any, len(row))
		for i, v := range row {
			out[r][i] = toJSON(v)
			if !isSealed(base.Policy, res.tables[i], res.origins[i]) || v == nil {
				continue
			}
			out[r][i] = encryptedCell
			k, hasKey := keyCol[res.tables[i]]
			blob, isBlob := v.([]byte)
			if err != nil || !hasKey || !isBlob {
				continue
			}
			if plain, err := d.Open(res.tables[i], res.origins[i], row[k], blob); err == nil {
				out[r][i] = toJSON(plain)
			}
		}
	}
	return out
}

// rowKeyColumns maps each origin table to the result column holding its row
// key, when the query selected it.
func rowKeyColumns(p policy.Policy, res *sqlResult) map[string]int {
	keys := map[string]int{}
	for _, t := range p.Tables {
		for i := range res.columns {
			if res.tables[i] == t.Name && res.origins[i] == t.RowKey {
				keys[t.Name] = i
			}
		}
	}
	return keys
}

func isSealed(p policy.Policy, table, column string) bool {
	for _, t := range p.Tables {
		if t.Name != table {
			continue
		}
		for _, c := range t.Columns {
			if c.Name == column {
				return c.Encrypted
			}
		}
	}
	return false
}

// clip keeps the audited query text short.
func clip(q string) string {
	if len(q) > auditSQLBytes {
		return q[:auditSQLBytes] + "…"
	}
	return q
}
