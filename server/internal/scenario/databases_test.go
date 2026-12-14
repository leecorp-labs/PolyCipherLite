package scenario_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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

// TestRemoveDatabase (ARCHITECTURE D48): a database created at run time is
// taken out after its name is typed again; its files are set aside, never
// deleted; the main database cannot be removed; the name cannot be reused;
// it stays out after a restart.
func TestRemoveDatabase(t *testing.T) {
	s := seeded(t)
	s.addUser(t, "boss", "users:email", "users:read,admin")
	boss := s.login(t, "boss")
	s.expect(t, req{"POST", "/v1/databases", boss, `{"name":"sales"}`}, 201, "")
	s.expect(t, req{"POST", "/v1/db/sales/tables", boss, `{"name":"orders","row_key":"id","columns":[{"name":"total","encrypted":true}]}`}, 201, "")
	s.expect(t, req{"POST", "/v1/db/sales/tables/orders/rows", boss, `{"id":"o1","total":42}`}, 201, "")

	s.expect(t, req{"DELETE", "/v1/databases/sales", s.login(t, "alice"), `{"confirm":"sales"}`}, 403, "forbidden")
	s.expect(t, req{"DELETE", "/v1/databases/sales", boss, `{"confirm":"sale"}`}, 400, "confirm_mismatch")
	s.expect(t, req{"DELETE", "/v1/databases/main", boss, `{"confirm":"main"}`}, 409, "not_removable")
	s.expect(t, req{"DELETE", "/v1/databases/ghost", boss, `{"confirm":"ghost"}`}, 404, "unknown_database")
	out := s.expect(t, req{"DELETE", "/v1/databases/sales", boss, `{"confirm":"sales"}`}, 200, "")
	aside, _ := out["set_aside"].(string)
	if _, err := os.Stat(filepath.Join(aside, "sales.db")); err != nil {
		t.Fatalf("set aside: %v %v", out, err)
	}
	if _, err := os.Stat(filepath.Join(s.dir, "sales.db")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the file is still in use: %v", err)
	}
	s.expect(t, req{"GET", "/v1/db/sales/tables", boss, ""}, 404, "unknown_database")
	s.expect(t, req{"POST", "/v1/databases", boss, `{"name":"sales"}`}, 409, "database_exists")

	s.close()
	if err := s.start(t); err != nil {
		t.Fatal(err)
	}
	boss = s.login(t, "boss")
	if got := s.expect(t, req{"GET", "/v1/databases", boss, ""}, 200, ""); strings.Contains(fmt.Sprint(got), "sales") {
		t.Fatalf("back after restart: %v", got)
	}
}
