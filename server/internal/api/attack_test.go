package api_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/queries"
)

// Break-in attempts: every external input of the API gets hostile values
// (quotes, escapes, comments, SQL and template injection, path traversal,
// control characters, other alphabets, very long strings). Whatever the
// input, the server must never serve data it should not, never fail with a
// 500, never echo the input back, and never show internal details.

var hostile = []string{
	`'`, `"`, `''`, `""`, "`", `\`, `\\`, `\'`, `\"`, `!`, `!!`, `alice!`, `rita!`,
	`' OR '1'='1`, `" OR "1"="1`, `' OR 1=1 --`, `admin'--`, `rita'--`, `rita"--`, `rita' #`,
	`'; DROP TABLE users; --`, `"; DELETE FROM users; --`, `1; SELECT * FROM notes`,
	`' UNION SELECT body FROM notes --`, `%`, `_`, `*`, `?`, `:email`, `@x`, `$1`,
	`../rita`, `..\rita`, `/etc/passwd`, `rita/../quinn`, `rita%00`, "rita\x00", "\x00",
	"rita\n", "\r\n", "\t", ` rita`, `rita `, `RITA`, "rіta", "🔑", `<script>alert(1)</script>`,
	`{{7*7}}`, `${7*7}`, `$(id)`, "`id`", `;`, `--`, `/*`, `*/`, `null`, `true`, `[]`, `{}`,
	strings.Repeat("A", 70000),
}

// leaks are texts that must never appear in an answer.
var leaks = []string{"goroutine", "panic", "sqlite3:", "runtime error", "/src/", ".go:", "SELECT", "pcl_queries"}

// raw sends a request whose path is already escaped and returns the status
// and the body.
func raw(h http.Handler, method, path, token, body string) (int, string) {
	req := httptest.NewRequest(method, "/", strings.NewReader(body))
	req.URL.Opaque = path
	req.URL.Path, _ = url.PathUnescape(strings.SplitN(path, "?", 2)[0])
	if q := strings.SplitN(path, "?", 2); len(q) == 2 {
		req.URL.RawQuery = q[1]
	}
	req.RequestURI = path
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

// probe names one attempt: where the payload went, and the payload.
type probe struct{ what, payload string }

// safe fails unless status is one of ok and body holds no leak and no echo
// of the payload.
func safe(t *testing.T, pr probe, status int, body string, ok ...int) {
	what, payload := pr.what, pr.payload
	t.Helper()
	allowed := false
	for _, s := range ok {
		allowed = allowed || status == s
	}
	if !allowed {
		t.Errorf("%s %q: status %d: %.200s", what, payload, status, body)
	}
	for _, l := range leaks {
		if strings.Contains(body, l) {
			t.Errorf("%s %q: answer shows %q: %.200s", what, payload, l, body)
		}
	}
	if len(payload) > 3 && strings.Contains(body, payload) {
		t.Errorf("%s %q: answer echoes the input", what, payload)
	}
}

// TestAttackLogin: hostile user names and passphrases never log in.
func TestAttackLogin(t *testing.T) {
	w := queryWorld(t)
	n := 0
	for _, user := range append(hostile, "rita") {
		for _, pass := range append(hostile, "rita pass"+`'`, "") {
			n++
			body := fmt.Sprintf(`{"user":%q,"passphrase":%q}`, user, pass)
			// a new address each time, so the address limit does not hide the answers
			code, out := sendXFF(w.h, body, fmt.Sprintf("10.%d.%d.%d", n>>16&255, n>>8&255, n&255))
			safe(t, probe{"login", user + "|" + pass}, code, out, 400, 401, 429)
		}
	}
	if code, _ := send(w.h, call{method: "POST", path: "/v1/login", body: `{"user":"quinn","passphrase":"quinn pass"}`, xff: "10.250.0.1", mtls: true}); code != 200 {
		t.Fatalf("a real user cannot log in after the attack: %d", code)
	}
	t.Logf("%d login attempts", n)
}

func sendXFF(h http.Handler, body, ip string) (int, string) {
	code, out := send(h, call{method: "POST", path: "/v1/login", body: body, xff: ip, mtls: true})
	return code, fmt.Sprint(out)
}

// TestAttackRoutes: hostile tables, row keys, columns, databases, search
// values and tokens never reach data they should not.
func TestAttackRoutes(t *testing.T) {
	w := queryWorld(t)
	quinn := w.login(t, "quinn")
	for _, p := range hostile {
		e := url.PathEscape(p)
		q := url.QueryEscape(p)
		code, out := raw(w.h, "GET", "/v1/tables/"+e+"/rows/u0", quinn, "")
		safe(t, probe{"table", p}, code, out, 400, 404, 405, 307) // 307: the router cleans "../" paths, no body
		code, out = raw(w.h, "GET", "/v1/tables/users/rows/"+e, quinn, "")
		safe(t, probe{"row key", p}, code, out, 400, 404, 405, 307)
		code, out = raw(w.h, "GET", "/v1/tables/users/rows/u0?columns="+q, quinn, "")
		safe(t, probe{"columns", p}, code, out, 400, 404)
		code, out = raw(w.h, "GET", "/v1/db/"+e+"/tables/users/rows/u0", quinn, "")
		safe(t, probe{"database", p}, code, out, 400, 404, 405, 307)
		code, out = raw(w.h, "POST", "/v1/tables/users/find", quinn, fmt.Sprintf(`{"column":"email","value":%q}`, p))
		safe(t, probe{"find value", p}, code, out, 200, 400)
		if code == 200 && strings.Contains(out, "u0") {
			t.Errorf("find %q matched a row", p)
		}
		code, out = raw(w.h, "POST", "/v1/tables/users/find", quinn, fmt.Sprintf(`{"column":%q,"value":"x"}`, p))
		safe(t, probe{"find column", p}, code, out, 400)
		code, out = raw(w.h, "GET", "/v1/session", p, "")
		safe(t, probe{"token", p}, code, out, 401)
	}
	// the data is still there and unchanged
	if got := w.expect(t, call{method: "GET", path: "/v1/tables/users/rows/u1", token: quinn}, 200, ""); got["email"] != "bia@example.com" {
		t.Fatalf("data changed: %v", got)
	}
}

// TestAttackNamedQueries: hostile values are bound, so they match nothing;
// hostile parameter and query names are refused.
func TestAttackNamedQueries(t *testing.T) {
	w := queryWorld(t)
	quinn, rita := w.login(t, "quinn"), w.login(t, "rita")
	w.expect(t, call{method: "POST", path: "/v1/queries", token: quinn, body: byEmail}, 201, "")
	for _, p := range hostile {
		code, out := raw(w.h, "POST", "/v1/queries/by_email/run", rita, fmt.Sprintf(`{"params":{"email":%q}}`, p))
		safe(t, probe{"query value", p}, code, out, 200, 400)
		if strings.Contains(out, "u0") || strings.Contains(out, "u1") {
			t.Errorf("value %q matched rows: %.200s", p, out)
		}
		code, out = raw(w.h, "POST", "/v1/queries/by_email/run", rita, fmt.Sprintf(`{"params":{%q:"ana@example.com"}}`, p))
		safe(t, probe{"param name", p}, code, out, 400)
		code, out = raw(w.h, "POST", "/v1/queries/"+url.PathEscape(p)+"/run", rita, `{"params":{}}`)
		safe(t, probe{"query name", p}, code, out, 400, 403, 404, 405, 307)
		if queries.ValidName(p) {
			continue // a valid name ("null", "true") is a real query; its creator gets the SQL back
		}
		code, out = raw(w.h, "POST", "/v1/queries", quinn, fmt.Sprintf(`{"name":%q,"sql":"SELECT 1"}`, p))
		safe(t, probe{"new query name", p}, code, out, 400, 409)
	}
}

// TestAttackConsole: attempts to get around the read-only console never read
// a table without the grant, never write, and never fail with a 500.
func TestAttackConsole(t *testing.T) {
	w, dana := sqlWorld(t)
	before := w.expect(t, call{method: "POST", path: "/v1/sql", token: dana, body: query("SELECT count(*) FROM users")}, 200, "")
	for _, q := range []string{
		"SELECT * FROM notes", "SELECT * FROM users UNION SELECT id, body, id, id, id FROM notes",
		"SELECT * FROM users; SELECT * FROM notes", "SELECT 1 -- \n; SELECT * FROM notes",
		`SELECT * FROM "notes"`, "SELECT * FROM [notes]", "SELECT * FROM `notes`", "SELECT * FROM main.notes",
		"select * from NOTES", "SELECT * FROM (SELECT * FROM notes)", "SELECT (SELECT body FROM notes)",
		"SELECT * FROM users WHERE id IN (SELECT id FROM notes)", "SELECT * FROM sqlite_master", "SELECT * FROM sqlite_schema",
		"SELECT * FROM temp.sqlite_master", "SELECT * FROM pragma_table_info('notes')", "SELECT * FROM pcl_queries",
		"PRAGMA writable_schema=1", "PRAGMA query_only=0", "ATTACH DATABASE 'x.db' AS x", "DETACH DATABASE main",
		"INSERT INTO users(id) VALUES('x')", "UPDATE users SET nickname='x'", "DELETE FROM users", "DROP TABLE users",
		"CREATE TABLE x(a)", "VACUUM", "VACUUM INTO 'x.db'", "REINDEX", "ANALYZE", "BEGIN", "SAVEPOINT a",
		"SELECT load_extension('x')", "SELECT readfile('/etc/passwd')", "SELECT writefile('x','y')", "SELECT randomblob(9)",
		"SELECT sqlite_version()", "SELECT zeroblob(1000000000)",
		"WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c) SELECT count(*) FROM c",
		"SELECT * FROM users WHERE id = '' OR 1=1 --'", "/*!*/ SELECT * FROM notes", "SELECT * FROM notes\x00",
		"SELECT * FROM users WHERE nickname = 'x';\nDELETE FROM users", strings.Repeat("SELECT 1 UNION ", 2000) + "SELECT 1",
	} {
		code, out := raw(w.h, "POST", "/v1/sql", dana, query(q))
		safe(t, probe{"console", ""}, code, out, 200, 400)
		if code == 200 && (strings.Contains(out, "note") || strings.Contains(out, "CREATE")) {
			t.Errorf("console %q read something it should not: %.200s", q, out)
		}
	}
	after := w.expect(t, call{method: "POST", path: "/v1/sql", token: dana, body: query("SELECT count(*) FROM users")}, 200, "")
	if fmt.Sprint(before["rows"]) != fmt.Sprint(after["rows"]) {
		t.Fatalf("the console changed the data: %v -> %v", before["rows"], after["rows"])
	}
}

// TestAttackBodies: malformed and oversized JSON never passes.
func TestAttackBodies(t *testing.T) {
	w := queryWorld(t)
	quinn := w.login(t, "quinn")
	for _, b := range []string{
		``, `{`, `}`, `[]`, `null`, `"x"`, `{"user":["rita"],"passphrase":"x"}`, `{"user":{"$ne":""},"passphrase":{"$ne":""}}`,
		`{"user":"rita","passphrase":"rita pass","admin":true}`, `{"user":"rita","passphrase":"rita pass"}{"x":1}`,
		`{"user":"rita","passphrase":"x","user":"quinn"}`, "{\"user\":\"rita\xff\",\"passphrase\":\"x\"}",
		`{"user":"rita","passphrase":` + strings.Repeat(`"x`, 1) + strings.Repeat("A", 2<<20) + `"}`,
	} {
		code, out := raw(w.h, "POST", "/v1/login", "", b)
		safe(t, probe{"login body", ""}, code, out, 400, 401, 413, 429)
	}
	for _, b := range []string{`{"id":"z","email":{"x":1}}`, `{"id":["z"]}`, `{"id":"z","nickname":"n","extra":1}`, `{"id":"z","email_idx":"forged"}`} {
		code, out := raw(w.h, "POST", "/v1/tables/users/rows", quinn, b)
		safe(t, probe{"row body", b}, code, out, 400)
	}
}
