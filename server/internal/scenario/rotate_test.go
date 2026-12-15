package scenario_test

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/rotation"
)

func (s *site) expectPending(t *testing.T, token, want string) {
	t.Helper()
	if out := s.expect(t, req{"GET", "/v1/tables/patients/reencrypt", token, ""}, 200, ""); fmt.Sprint(out["pending"]) != want {
		t.Fatalf("pending: %v; want %s", out, want)
	}
}

// TestKeyRotation (ARCHITECTURE D38): an administrator rotates a table
// created at run time; revoking a user's decrypt grant rotates it too; live
// sessions of the other users get the new keys without a new login; tables
// of the policy file are refused (rotated offline).
func TestKeyRotation(t *testing.T) {
	s := seeded(t)
	s.addUser(t, "boss", "users:email", "users:read,admin")
	boss, alice := s.login(t, "boss"), s.login(t, "alice")
	s.expect(t, req{"POST", "/v1/tables", boss, `{` + patientsTable + `}`}, 201, "")
	s.expect(t, req{"POST", "/v1/tables/patients/rows", boss, `{"id":"p1","name":"Ana","diagnosis":"flu","ward":"3"}`}, 201, "")

	s.expect(t, req{"POST", "/v1/tables/patients/rotate", boss, ""}, 200, "")
	s.expectPending(t, boss, "2")
	s.expect(t, req{"POST", "/v1/tables/patients/reencrypt", alice, ""}, 403, "forbidden")
	out := s.expect(t, req{"POST", "/v1/tables/patients/reencrypt", boss, ""}, 200, "")
	if fmt.Sprint(out["values"], out["unreadable"], out["done"]) != "2 0 true" {
		t.Fatalf("reencrypt: %v", out)
	}
	s.expectPending(t, boss, "0")
	s.expect(t, req{"POST", "/v1/tables/patients/rotate", alice, ""}, 403, "forbidden")
	s.expect(t, req{"POST", "/v1/tables/users/rotate", boss, ""}, 409, "keys_in_file")
	s.expect(t, req{"POST", "/v1/tables/ghost/rotate", boss, ""}, 404, "unknown_table")
	if got := s.expect(t, req{"GET", "/v1/tables/patients/rows/p1?columns=diagnosis", boss, ""}, 200, ""); got["diagnosis"] != "flu" {
		t.Fatalf("creator after rotation, same session: %v", got)
	}

	nurse := `{"name":"nurse","decrypt":["patients"],"tables":{"patients":"write"},"passphrase":{"passphrase":"nurse passphrase 0001"}}`
	s.expect(t, req{"POST", "/v1/users", boss, nurse}, 201, "")
	n := s.login(t, "nurse")
	s.expect(t, req{"POST", "/v1/tables/patients/rows", n, `{"id":"p2","name":"Bia","diagnosis":"cold","ward":"1"}`}, 201, "")
	out = s.expect(t, req{"PUT", "/v1/users/nurse", boss, `{"tables":{"patients":"read"},"decrypt":["patients:name"]}`}, 200, "")
	if fmt.Sprint(out["rotated"]) != "[patients]" {
		t.Fatalf("revoking diagnosis did not rotate: %v", out)
	}
	if got := s.expect(t, req{"GET", "/v1/tables/patients/rows/p2?columns=diagnosis", boss, ""}, 200, ""); got["diagnosis"] != "cold" {
		t.Fatalf("creator after the second rotation: %v", got)
	}
	n = s.login(t, "nurse")
	s.expect(t, req{"GET", "/v1/tables/patients/rows/p2?columns=name", n, ""}, 200, "")
	s.expect(t, req{"GET", "/v1/tables/patients/rows/p2?columns=diagnosis", n, ""}, 403, "no_key")
	if !strings.Contains(s.log.String(), `"event":"keys.rotate"`) {
		t.Fatal("rotation not audited")
	}
	s.close()
	if err := s.start(t); err != nil {
		t.Fatal(err)
	}
	n = s.login(t, "nurse")
	s.expect(t, req{"GET", "/v1/tables/patients/rows/p2?columns=name", n, ""}, 200, "")
}

// TestAutomaticReencryption (D38): with the schedule on, values move to the
// new keys by themselves after each rotation, while two users read and
// write without a single error and without logging in again.
func TestAutomaticReencryption(t *testing.T) {
	s := seeded(t)
	s.addUser(t, "boss", "users:email", "users:read,admin")
	s.close()
	s.rotation = rotation.Settings{Auto: true, Interval: 20 * time.Millisecond, Budget: 5 * time.Second, Batch: 7}
	if err := s.start(t); err != nil {
		t.Fatal(err)
	}
	boss := s.login(t, "boss")
	s.expect(t, req{"POST", "/v1/tables", boss, `{` + patientsTable + `}`}, 201, "")
	const rows = 150
	for i := range rows {
		s.expect(t, req{"POST", "/v1/tables/patients/rows", boss, fmt.Sprintf(`{"id":"p%d","name":"Ana","diagnosis":"d0"}`, i)}, 201, "")
	}
	s.expect(t, req{"POST", "/v1/users", boss, `{"name":"nurse","decrypt":["patients"],"tables":{"patients":"write"},"passphrase":{"passphrase":"nurse passphrase 0001"}}`}, 201, "")
	nurse := s.login(t, "nurse")

	ctx, stop := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	versions := make([][]int, 2)
	for w, token := range []string{boss, nurse} {
		versions[w] = make([]int, rows)
		wg.Go(func() { s.readAndWrite(ctx, t, token, w, versions[w]) })
	}
	for range 6 {
		s.expect(t, req{"POST", "/v1/tables/patients/rotate", boss, ""}, 200, "")
		time.Sleep(150 * time.Millisecond)
	}
	stop()
	wg.Wait()
	deadline := time.Now().Add(10 * time.Second)
	for fmt.Sprint(s.expect(t, req{"GET", "/v1/tables/patients/reencrypt", boss, ""}, 200, "")["pending"]) != "0" {
		if time.Now().After(deadline) {
			t.Fatal("values left under old keys")
		}
		time.Sleep(20 * time.Millisecond)
	}
	for i := range rows {
		want := fmt.Sprintf("d%d", versions[i%2][i])
		if got := s.expect(t, req{"GET", fmt.Sprintf("/v1/tables/patients/rows/p%d?columns=diagnosis", i), nurse, ""}, 200, ""); got["diagnosis"] != want {
			t.Fatalf("row %d: %v; want %s", i, got, want)
		}
	}
}

// readAndWrite updates the rows of worker w (every second row) and reads
// the others until ctx ends; versions records the last value written.
func (s *site) readAndWrite(ctx context.Context, t *testing.T, token string, w int, versions []int) {
	for i := 0; ctx.Err() == nil; i = (i + 1) % len(versions) {
		path := fmt.Sprintf("/v1/tables/patients/rows/p%d", i)
		if i%2 != w {
			if code, out := s.call(t, "GET", path+"?columns=name,diagnosis", token, ""); code != 200 {
				t.Errorf("read during rotation: %d %v", code, out)
				return
			}
			continue
		}
		if code, out := s.call(t, "PATCH", path, token, fmt.Sprintf(`{"diagnosis":"d%d"}`, versions[i]+1)); code != 204 {
			t.Errorf("write during rotation: %d %v (audit: %s)", code, out, s.lastAuditError())
			return
		}
		versions[i]++
	}
}
