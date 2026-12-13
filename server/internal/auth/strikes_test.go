package auth_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/audit"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/auth"
)

// striking returns a service over f's users with a limit of 3 strikes.
func (f *fixture) striking(t *testing.T) *auth.Service {
	t.Helper()
	svc, err := auth.New(auth.Config{UsersDir: f.dir, Pepper: pepper, TTL: 15 * time.Minute, Audit: audit.New(f.log),
		Now: f.clock.now, Cost: &cost, StrikeLimit: 3})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	return svc
}

// TestStrikesBlock: the third strike blocks the user, ends the session and
// survives a restart; only the right passphrase learns about the block.
func TestStrikesBlock(t *testing.T) {
	f := newFixture(t)
	svc := f.striking(t)
	token, _, err := svc.Login("alice", []byte("alice pass"), "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if got := []bool{svc.Strike("alice", "10.0.0.1", "salaries"), svc.Strike("alice", "10.0.0.1", "salaries"),
		svc.Strike("alice", "10.0.0.1", "salaries")}; got[0] || got[1] || !got[2] {
		t.Fatalf("strikes blocked at %v, want only the third", got)
	}
	if _, ok := svc.Session(token); ok {
		t.Error("session survived the block")
	}
	if _, err := os.Stat(filepath.Join(f.dir, "alice.blocked")); err != nil {
		t.Errorf("block marker: %v", err)
	}
	if _, _, err := svc.Login("alice", []byte("alice pass"), "10.0.0.1"); !errors.Is(err, auth.ErrBlocked) {
		t.Errorf("login while blocked: %v", err)
	}
	if _, _, err := svc.Login("alice", []byte("wrong"), "10.0.0.1"); !errors.Is(err, auth.ErrBadLogin) {
		t.Errorf("wrong passphrase while blocked must not reveal the block: %v", err)
	}
	if _, _, err := f.striking(t).Login("alice", []byte("alice pass"), "10.0.0.1"); !errors.Is(err, auth.ErrBlocked) {
		t.Errorf("block lost on restart: %v", err)
	}
	f.expectAudit(t, `"event":"access.strike","user":"alice"`, `"event":"auth.blocked"`, `"severity":"security"`)
}

func (f *fixture) expectAudit(t *testing.T, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(f.log.String(), want) {
			t.Errorf("audit lacks %s", want)
		}
	}
}

// TestUnblock: an administrator lifts the block (audited); the strikes
// start again from zero.
func TestUnblock(t *testing.T) {
	f := newFixture(t)
	svc := f.striking(t)
	if err := svc.Unblock("alice", "socket"); !errors.Is(err, auth.ErrNotBlocked) {
		t.Errorf("unblock a free user: %v", err)
	}
	for range 3 {
		svc.Strike("alice", "10.0.0.1", "t")
	}
	if err := svc.Unblock("alice", "socket"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.Login("alice", []byte("alice pass"), "10.0.0.1"); err != nil {
		t.Errorf("login after unblock: %v", err)
	}
	if svc.Strike("alice", "10.0.0.1", "t") {
		t.Error("strikes not cleared by unblock")
	}
	if err := svc.Unblock("../x", "socket"); err == nil {
		t.Error("invalid user name accepted")
	}
	if !strings.Contains(f.log.String(), `"event":"auth.unblock","user":"alice","detail":"socket"`) {
		t.Errorf("unblock not audited: %s", f.log)
	}
}

// TestStrikeWindow: strikes older than the window do not count; a limit of
// 0 only audits.
func TestStrikeWindow(t *testing.T) {
	f := newFixture(t)
	svc := f.striking(t)
	svc.Strike("alice", "", "t")
	svc.Strike("alice", "", "t")
	f.clock.add(16 * time.Minute)
	for range 2 {
		if svc.Strike("alice", "", "t") {
			t.Error("old strikes counted")
		}
	}
	for range 10 {
		if f.svc.Strike("alice", "", "t") {
			t.Fatal("limit 0 blocked")
		}
	}
}

// TestSetLimits (ARCHITECTURE D42): new limits apply at once, to live
// sessions too: a shorter lifetime ends an idle session sooner, and a lower
// strike limit blocks sooner.
func TestSetLimits(t *testing.T) {
	f := newFixture(t)
	svc := f.striking(t)
	token, _, err := svc.Login("alice", []byte("alice pass"), "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	svc.SetLimits(time.Minute, 1, time.Hour)
	if _, ok := svc.Session(token); !ok { // the request gets the new lifetime
		t.Fatal("session lost")
	}
	f.clock.add(2 * time.Minute)
	if _, ok := svc.Session(token); ok {
		t.Fatal("the session outlived the new lifetime")
	}
	if !svc.Strike("bob", "10.0.0.2", "salaries") {
		t.Fatal("a limit of 1 did not block at the first strike")
	}
}
