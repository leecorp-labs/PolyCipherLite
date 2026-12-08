package api_test

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

// sqlWorld has two users rows written by alice (email key, users:write).
func sqlWorld(t *testing.T) (*world, string) {
	t.Helper()
	w := newWorld(t)
	alice := w.login(t, "alice")
	for i, e := range []string{"ana@example.com", "bia@example.com"} {
		w.expect(t, call{method: "POST", path: "/v1/tables/users/rows", token: alice,
			body: fmt.Sprintf(`{"id":"u%d","email":%q,"nickname":"n%d"}`, i, e, i)}, 201, "")
	}
	return w, w.login(t, "dana")
}

func query(q string) string { return fmt.Sprintf(`{"query":%q}`, q) }

// TestSQLConsoleDecrypts: sealed columns open after SQL when the row key is
// in the result and the user holds the key; otherwise they stay marked.
func TestSQLConsoleDecrypts(t *testing.T) {
	w, dana := sqlWorld(t)
	res := w.expect(t, call{method: "POST", path: "/v1/sql", token: dana,
		body: query("SELECT id, email, nickname FROM users ORDER BY id")}, 200, "")
	rows, _ := res["rows"].([]any)
	if len(rows) != 2 || fmt.Sprint(rows[0]) != "[u0 ana@example.com n0]" || fmt.Sprint(res["columns"]) != "[id email nickname]" {
		t.Fatalf("result = %v", res)
	}
	res = w.expect(t, call{method: "POST", path: "/v1/sql", token: dana, body: query("SELECT email FROM users")}, 200, "")
	if rows, _ := res["rows"].([]any); fmt.Sprint(rows[0]) != "[map[encrypted:true]]" {
		t.Fatalf("without the row key: %v", res)
	}
	w.expect(t, call{method: "POST", path: "/v1/sql", token: dana, body: query("INSERT INTO users (id) VALUES ('x')")}, 400, "sql_denied")
	res = w.expect(t, call{method: "POST", path: "/v1/sql", token: dana, body: query("SELECT id, salary FROM users WHERE id = 'u0'")}, 200, "")
	if rows, _ := res["rows"].([]any); fmt.Sprint(rows[0]) != "[u0 <nil>]" {
		t.Fatalf("null salary: %v", res)
	}
}

func TestSQLConsoleRefusals(t *testing.T) {
	w, dana := sqlWorld(t)
	for q, code := range map[string]string{
		"SELECT * FROM notes":                    "sql_denied",
		"INSERT INTO users (id) VALUES ('x')":    "sql_denied",
		"DELETE FROM users":                      "sql_denied",
		"PRAGMA table_info(users)":               "sql_denied",
		"SELECT * FROM sqlite_schema":            "sql_denied",
		"ATTACH DATABASE 'x.db' AS x":            "sql_denied",
		"SELECT random()":                        "sql_denied", // core function, not in the allowed list
		"SELECT load_extension('x')":             "sql_error",  // not even compiled in
		"SELECT 1; SELECT 2":                     "sql_multiple",
		"SELEC nonsense":                         "sql_error",
		"SELECT id FROM users; DROP TABLE users": "sql_multiple",
	} {
		t.Run(q, func(t *testing.T) {
			w.expect(t, call{method: "POST", path: "/v1/sql", token: dana, body: query(q)}, 400, code)
		})
	}
	w.expect(t, call{method: "POST", path: "/v1/sql", token: dana, body: `{"query":""}`}, 400, "bad_value")
	w.expect(t, call{method: "POST", path: "/v1/sql", token: dana, body: query(strings.Repeat("x", 9000))}, 400, "bad_value")
	w.expect(t, call{method: "POST", path: "/v1/sql", token: w.login(t, "alice"), body: query("SELECT 1")}, 403, "forbidden")
	w.expect(t, call{method: "POST", path: "/v1/sql", body: query("SELECT 1")}, 401, "unauthorized")
	if !bytes.Contains(w.log.Bytes(), []byte(`"event":"sql.query"`)) || !bytes.Contains(w.log.Bytes(), []byte(`sql not granted`)) {
		t.Fatalf("console not audited: %s", w.log)
	}
}

func TestSQLConsoleQueries(t *testing.T) {
	w, dana := sqlWorld(t)
	res := w.expect(t, call{method: "POST", path: "/v1/sql", token: dana, body: query("SELECT count(*) AS n FROM users")}, 200, "")
	if fmt.Sprint(res["rows"]) != "[[2]]" {
		t.Fatalf("count: %v", res)
	}
	res = w.expect(t, call{method: "POST", path: "/v1/sql", token: dana,
		body: query("WITH RECURSIVE s(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM s WHERE i < 5) SELECT i FROM s")}, 200, "")
	if rows, _ := res["rows"].([]any); len(rows) != 5 {
		t.Fatalf("CTE: %v", res)
	}
	res = w.expect(t, call{method: "POST", path: "/v1/sql", token: dana,
		body: `{"query":"WITH RECURSIVE s(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM s WHERE i < 50) SELECT i FROM s","limit":10}`}, 200, "")
	if rows, _ := res["rows"].([]any); len(rows) != 10 || res["truncated"] != true {
		t.Fatalf("limit: %v", res)
	}
}
