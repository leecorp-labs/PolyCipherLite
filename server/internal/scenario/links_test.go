package scenario_test

import (
	"fmt"
	"testing"
)

// TestTableLinks (ARCHITECTURE D44): a table created through the API points
// to another by id (a SQL foreign key) or by a blind link (encrypted, with a
// blind index); values that are not row keys of the target are refused, a
// referenced row cannot be deleted, and the schema shows the links.
func TestTableLinks(t *testing.T) {
	s := seeded(t)
	s.addUser(t, "boss", "users:email", "users:read,admin")
	boss := s.login(t, "boss")
	s.expect(t, req{"POST", "/v1/tables", boss, `{` + patientsTable + `}`}, 201, "")
	visits := `{"name":"visits","row_key":"id","columns":[{"name":"patient_id","references":"patients"},
		{"name":"patient","encrypted":true,"index":"patient_idx","references":"patients"},{"name":"note"}]}`
	s.expect(t, req{"POST", "/v1/tables", boss, visits}, 201, "")
	s.expect(t, req{"POST", "/v1/tables", boss, `{"name":"bad","row_key":"id","columns":[{"name":"x","references":"ghost"}]}`}, 400, "bad_table")

	s.expect(t, req{"POST", "/v1/tables/patients/rows", boss, `{"id":"p1","name":"Ana","diagnosis":"flu","ward":"3"}`}, 201, "")
	s.expect(t, req{"POST", "/v1/tables/visits/rows", boss, `{"id":"v1","patient_id":"p1","patient":"p1","note":"first"}`}, 201, "")
	s.expect(t, req{"POST", "/v1/tables/visits/rows", boss, `{"id":"v2","patient_id":"p9"}`}, 409, "link_target")
	s.expect(t, req{"POST", "/v1/tables/visits/rows", boss, `{"id":"v3","patient":"p9"}`}, 409, "link_target")
	s.expect(t, req{"DELETE", "/v1/tables/patients/rows/p1", boss, ""}, 409, "linked")

	out := s.expect(t, req{"POST", "/v1/tables/visits/find", boss, `{"column":"patient","value":"p1"}`}, 200, "")
	if fmt.Sprint(out["rows"]) == "[]" {
		t.Fatalf("find by the blind link: %v", out)
	}
	out = s.expect(t, req{"GET", "/v1/tables?all=1", boss, ""}, 200, "")
	links := map[string]string{}
	for _, tb := range out["tables"].([]any) {
		for _, c := range tb.(map[string]any)["columns"].([]any) {
			if ref, _ := c.(map[string]any)["references"].(string); ref != "" {
				links[c.(map[string]any)["name"].(string)] = ref
			}
		}
	}
	if fmt.Sprint(links) != "map[patient:patients patient_id:patients]" {
		t.Fatalf("schema links: %v", links)
	}
	s.expect(t, req{"DELETE", "/v1/tables/visits/rows/v1", boss, ""}, 204, "")
	s.expect(t, req{"DELETE", "/v1/tables/patients/rows/p1", boss, ""}, 204, "")
}
