package scenario_test

import (
	"fmt"
	"strings"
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
	if fmt.Sprint(out["writes"], out["saved"]) != "map[checkpoint_ms:1000 wal_hard_limit_mb:1024 wal_soft_limit_mb:64 write_queue:true] []" {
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
	if fmt.Sprint(out["writes"], out["saved"]) != "map[checkpoint_ms:250 wal_hard_limit_mb:0 wal_soft_limit_mb:32 write_queue:false] [writes]" {
		t.Fatalf("changed: %v", out)
	}
	s.expect(t, req{"POST", "/v1/tables/users/rows", alice, `{"id":"u3","email":"caio@example.com","salary":1,"nickname":"caio"}`}, 201, "")

	s.close()
	if err := s.start(t); err != nil {
		t.Fatal(err)
	}
	boss = s.login(t, "boss")
	out = s.expect(t, req{"GET", "/v1/settings", boss, ""}, 200, "")
	if fmt.Sprint(out["writes"], out["saved"]) != "map[checkpoint_ms:250 wal_hard_limit_mb:0 wal_soft_limit_mb:32 write_queue:false] [writes]" {
		t.Fatalf("after reopen: %v", out)
	}
	if got := s.expect(t, req{"GET", "/v1/tables/users/rows/u3?columns=nickname", boss, ""}, 200, ""); got["nickname"] != "caio" {
		t.Fatalf("row written under the new settings: %v", got)
	}
}

// TestRuntimeSettings (ARCHITECTURE D42): rotation and access settings
// change at run time, are checked, apply at once (the plain login is
// refused as soon as it is turned off) and are kept over a restart.
func TestRuntimeSettings(t *testing.T) {
	s := seeded(t)
	s.addUser(t, "boss", "users:email", "users:read,admin")
	boss := s.login(t, "boss")
	out := s.expect(t, req{"GET", "/v1/settings", boss, ""}, 200, "")
	if fmt.Sprint(out["access"]) != "map[login_plaintext:true session_ttl_s:3600 strike_limit:5 strike_window_s:900]" {
		t.Fatalf("access defaults: %v", out["access"])
	}
	for _, bad := range []string{
		`{"access":{"session_ttl_s":0,"strike_limit":5,"strike_window_s":900,"login_plaintext":true}}`,
		`{"access":{"session_ttl_s":60,"strike_limit":5000,"strike_window_s":900,"login_plaintext":true}}`,
		`{"rotation":{"key_rotation_hours":0,"reencrypt_auto":true,"reencrypt_interval_s":3600,"reencrypt_budget_s":60,"reencrypt_batch":100,"reencrypt_window":"25:00-26:00"}}`,
		`{"rotation":{"key_rotation_hours":0,"reencrypt_auto":true,"reencrypt_interval_s":10,"reencrypt_budget_s":60,"reencrypt_batch":100,"reencrypt_window":""}}`,
	} {
		s.expect(t, req{"PUT", "/v1/settings", boss, bad}, 400, "bad_settings")
	}

	off := `{"access":{"session_ttl_s":600,"strike_limit":3,"strike_window_s":60,"login_plaintext":false}}`
	s.expect(t, req{"PUT", "/v1/settings", boss, off}, 200, "")
	s.expect(t, req{"POST", "/v1/login", "", `{"user":"alice","passphrase":"alice passphrase 0001"}`}, 403, "login_plaintext_off")
	rot := `{"rotation":{"key_rotation_hours":720,"reencrypt_auto":true,"reencrypt_interval_s":1800,"reencrypt_budget_s":120,"reencrypt_batch":250,"reencrypt_window":"02:00-05:00"},
		"access":{"session_ttl_s":600,"strike_limit":3,"strike_window_s":60,"login_plaintext":true}}`
	out = s.expect(t, req{"PUT", "/v1/settings", boss, rot}, 200, "")
	if fmt.Sprint(out["saved"]) != "[rotation access]" {
		t.Fatalf("saved groups: %v", out["saved"])
	}
	s.login(t, "alice") // plain login back on

	s.close()
	if err := s.start(t); err != nil {
		t.Fatal(err)
	}
	boss = s.login(t, "boss")
	out = s.expect(t, req{"GET", "/v1/settings", boss, ""}, 200, "")
	if fmt.Sprint(out["rotation"], out["access"]) != "map[key_rotation_hours:720 reencrypt_auto:true reencrypt_batch:250 reencrypt_budget_s:120 reencrypt_interval_s:1800 reencrypt_window:02:00-05:00] map[login_plaintext:true session_ttl_s:600 strike_limit:3 strike_window_s:60]" {
		t.Fatalf("after restart: %v %v", out["rotation"], out["access"])
	}
}

// TestEmergencySeal (D42): an administrator seals the instance at once;
// every session ends with it, and other users may not.
func TestEmergencySeal(t *testing.T) {
	s := seeded(t)
	s.addUser(t, "boss", "users:email", "users:read,admin")
	boss, alice := s.login(t, "boss"), s.login(t, "alice")
	s.expect(t, req{"POST", "/v1/seal", alice, ""}, 403, "forbidden")
	s.expect(t, req{"GET", "/v1/session", alice, ""}, 200, "")
	s.expect(t, req{"POST", "/v1/seal", boss, ""}, 200, "")
	s.expect(t, req{"GET", "/v1/session", alice, ""}, 503, "not_ready")
	s.expect(t, req{"GET", "/v1/session", boss, ""}, 503, "not_ready")
	if !strings.Contains(s.log.String(), `"event":"admin.seal"`) || !strings.Contains(s.log.String(), `"event":"seal.seal"`) {
		t.Fatal("the seal is not audited")
	}
}
