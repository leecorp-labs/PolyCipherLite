package scenario_test

import (
	"fmt"
	"strings"
	"testing"
)

// TestStatus (ARCHITECTURE D49): the console's Monitoring tab reads what
// the instance costs and how it is used: process, disk, requests by route
// pattern, sign-ins and refusals, and the size of each database; only
// administrators read it, and it holds no table, key or user name. (The
// seeded site signs alice in once already: three sign-ins.)
func TestStatus(t *testing.T) {
	s := seeded(t)
	s.addUser(t, "boss", "users:email", "users:read,admin")
	boss, alice := s.login(t, "boss"), s.login(t, "alice")
	s.call(t, "POST", "/v1/login", "", `{"user":"alice","passphrase":"wrong passphrase 0001"}`)
	s.expect(t, req{"GET", "/v1/tables/users/rows/u1", alice, ""}, 200, "")
	s.expect(t, req{"GET", "/v1/status", alice, ""}, 403, "forbidden")

	out := s.expect(t, req{"GET", "/v1/status", boss, ""}, 200, "")
	process := out["process"].(map[string]any)
	events := out["events"].(map[string]any)
	if process["cpu_seconds"].(float64) <= 0 || process["rss_bytes"].(float64) <= 0 {
		t.Errorf("process: %v", process)
	}
	if fmt.Sprint(events["logins"]) != "3" || fmt.Sprint(events["logins_refused"]) != "1" {
		t.Errorf("events: %v", events)
	}
	if out["disk"].(map[string]any)["total_bytes"].(float64) <= 0 {
		t.Errorf("disk: %v", out["disk"])
	}
	dbs := out["databases"].([]any)
	if len(dbs) != 1 || dbs[0].(map[string]any)["file_bytes"].(float64) <= 0 {
		t.Errorf("databases: %v", dbs)
	}
	all := fmt.Sprint(out)
	if !strings.Contains(all, "/v1/tables/{table}/rows/{key}") {
		t.Errorf("routes: %v", out["routes"])
	}
	for _, leak := range []string{"alice", "boss", "u1", "ana@example.com"} {
		if strings.Contains(all, leak) {
			t.Errorf("the status shows %q", leak)
		}
	}
}
