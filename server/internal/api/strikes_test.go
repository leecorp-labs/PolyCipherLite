package api_test

import (
	"strings"
	"testing"
)

// TestStrikesOverHTTP: a role the user lacks, a key the user lacks and a
// table outside the SQL grants are strikes; the limit ends the session and
// refuses the next login with "blocked".
func TestStrikesOverHTTP(t *testing.T) {
	w := newWorld(t, 3)
	bob := w.login(t, "bob")
	w.expect(t, call{method: "POST", path: "/v1/tables/users/rows", token: bob, body: `{"id":"x"}`}, 403, "forbidden")
	w.expect(t, call{method: "GET", path: "/v1/session", token: bob}, 200, "")

	dana := w.login(t, "dana")
	w.expect(t, call{method: "POST", path: "/v1/sql", token: dana, body: query("SELECT * FROM notes")}, 400, "sql_denied")
	w.expect(t, call{method: "POST", path: "/v1/sql", token: dana, body: query("SELECT random()")}, 400, "sql_denied") // not a strike
	if n := strings.Count(w.log.String(), `"event":"access.strike","user":"dana"`); n != 1 {
		t.Errorf("dana strikes = %d, want 1:\n%s", n, w.log)
	}

	w.expect(t, call{method: "DELETE", path: "/v1/tables/users/rows/x", token: bob}, 403, "forbidden")
	w.expect(t, call{method: "PATCH", path: "/v1/tables/users/rows/x", token: bob, body: `{"nickname":"n"}`}, 403, "forbidden")
	w.expect(t, call{method: "GET", path: "/v1/session", token: bob}, 401, "unauthorized")
	w.expect(t, call{method: "POST", path: "/v1/login", body: `{"user":"bob","passphrase":"bob pass"}`}, 403, "blocked")
	if !strings.Contains(w.log.String(), `"event":"auth.blocked","user":"bob"`) {
		t.Errorf("block not audited:\n%s", w.log)
	}
}
