package scenario_test

import (
	"fmt"
	"testing"
)

// TestCreateDatabase (ARCHITECTURE D43): an administrator creates a
// database at run time, with no passphrase; it is usable at once, refuses a
// repeated or bad name and other users, and opens again with its data after
// a restart.
func TestCreateDatabase(t *testing.T) {
	s := seeded(t)
	s.addUser(t, "boss", "users:email", "users:read,admin")
	boss, alice := s.login(t, "boss"), s.login(t, "alice")

	s.expect(t, req{"POST", "/v1/databases", alice, `{"name":"sales"}`}, 403, "forbidden")
	s.expect(t, req{"POST", "/v1/databases", boss, `{"name":"sales"}`}, 201, "")
	s.expect(t, req{"POST", "/v1/databases", boss, `{"name":"sales"}`}, 409, "database_exists")
	s.expect(t, req{"POST", "/v1/databases", boss, `{"name":"main"}`}, 409, "database_exists")
	s.expect(t, req{"POST", "/v1/databases", boss, `{"name":"Bad-Name"}`}, 400, "bad_database_name")
	out := s.expect(t, req{"GET", "/v1/databases", boss, ""}, 200, "")
	if fmt.Sprint(out["databases"]) != "[map[default:true name:main tables:2] map[default:false name:sales tables:0]]" {
		t.Fatalf("list: %v", out)
	}
	orders := `{"name":"orders","row_key":"id","columns":[{"name":"total","encrypted":true}]}`
	s.expect(t, req{"POST", "/v1/db/sales/tables", boss, orders}, 201, "")
	s.expect(t, req{"POST", "/v1/db/sales/tables/orders/rows", boss, `{"id":"o1","total":42}`}, 201, "")

	s.close()
	if err := s.start(t); err != nil {
		t.Fatal(err)
	}
	boss = s.login(t, "boss")
	if got := s.expect(t, req{"GET", "/v1/db/sales/tables/orders/rows/o1", boss, ""}, 200, ""); fmt.Sprint(got["total"]) != "42" {
		t.Fatalf("after restart: %v", got)
	}
}
