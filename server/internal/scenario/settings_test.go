package scenario_test

import (
	"fmt"
	"testing"
)

// TestWriteSettings (ARCHITECTURE D41): an administrator reads and changes
// the tuning of the writes at run time; values out of bounds and other users
// are refused; the saved tuning wins over the configuration when the
// instance opens again, and writes keep working under it.
func TestWriteSettings(t *testing.T) {
	s := seeded(t)
	s.addUser(t, "boss", "users:email", "users:read,admin")
	boss, alice := s.login(t, "boss"), s.login(t, "alice")

	out := s.expect(t, req{"GET", "/v1/settings", boss, ""}, 200, "")
	if fmt.Sprint(out["writes"], out["saved"]) != "map[checkpoint_ms:1000 wal_hard_limit_mb:1024 wal_soft_limit_mb:64 write_queue:true] false" {
		t.Fatalf("defaults: %v", out)
	}
	if wal, _ := out["wal"].([]any); len(wal) != 1 {
		t.Fatalf("WAL stats of the main database: %v", out["wal"])
	}
	s.expect(t, req{"GET", "/v1/settings", alice, ""}, 403, "forbidden")
	s.expect(t, req{"PUT", "/v1/settings", alice, `{"writes":{"checkpoint_ms":500}}`}, 403, "forbidden")
	for _, bad := range []string{
		`{"writes":{"checkpoint_ms":5,"wal_soft_limit_mb":64,"wal_hard_limit_mb":1024,"write_queue":true}}`,
		`{"writes":{"checkpoint_ms":1000,"wal_soft_limit_mb":512,"wal_hard_limit_mb":256,"write_queue":true}}`,
		`{"writes":{"checkpoint_ms":1000,"wal_soft_limit_mb":-1,"wal_hard_limit_mb":0,"write_queue":true}}`,
	} {
		s.expect(t, req{"PUT", "/v1/settings", boss, bad}, 400, "bad_settings")
	}
	s.expect(t, req{"PUT", "/v1/settings", boss, `{"writes":{"checkpoint_ms":1000},"other":1}`}, 400, "bad_request")

	set := `{"writes":{"checkpoint_ms":250,"wal_soft_limit_mb":32,"wal_hard_limit_mb":0,"write_queue":false}}`
	out = s.expect(t, req{"PUT", "/v1/settings", boss, set}, 200, "")
	if fmt.Sprint(out["writes"], out["saved"]) != "map[checkpoint_ms:250 wal_hard_limit_mb:0 wal_soft_limit_mb:32 write_queue:false] true" {
		t.Fatalf("changed: %v", out)
	}
	s.expect(t, req{"POST", "/v1/tables/users/rows", alice, `{"id":"u3","email":"caio@example.com","salary":1,"nickname":"caio"}`}, 201, "")

	s.close()
	if err := s.start(t); err != nil {
		t.Fatal(err)
	}
	boss = s.login(t, "boss")
	out = s.expect(t, req{"GET", "/v1/settings", boss, ""}, 200, "")
	if fmt.Sprint(out["writes"], out["saved"]) != "map[checkpoint_ms:250 wal_hard_limit_mb:0 wal_soft_limit_mb:32 write_queue:false] true" {
		t.Fatalf("after reopen: %v", out)
	}
	if got := s.expect(t, req{"GET", "/v1/tables/users/rows/u3?columns=nickname", boss, ""}, 200, ""); got["nickname"] != "caio" {
		t.Fatalf("row written under the new settings: %v", got)
	}
}
