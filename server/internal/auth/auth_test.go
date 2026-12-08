package auth_test

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/internal/unsealx"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/audit"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/auth"
)

var (
	cost   = keyring.Argon2Params{Time: 1, MemoryKiB: 8 * 1024, Threads: 1}
	pepper = bytes.Repeat([]byte{9}, keyring.MinPepperSize)
)

// clock is a settable time source.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }

func (c *clock) add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

type fixture struct {
	svc   *auth.Service
	clock *clock
	dir   string
	log   *bytes.Buffer
}

// newFixture creates user "alice" (passphrase "alice pass") holding purpose
// column:users.email, sealed with the pepper.
func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{clock: &clock{t: time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)}, dir: t.TempDir(), log: &bytes.Buffer{}}
	f.addUser(t, "alice", "alice pass", true)
	svc, err := auth.New(auth.Config{UsersDir: f.dir, Pepper: pepper, TTL: 15 * time.Minute, Audit: audit.New(f.log), Now: f.clock.now, Cost: &cost})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	f.svc = svc
	return f
}

func (f *fixture) addUser(t *testing.T, name, pass string, peppered bool) {
	t.Helper()
	opts := []keyring.Option{keyring.WithArgon2Params(cost)}
	if peppered {
		opts = append(opts, keyring.WithPepper(pepper))
	}
	r := keyring.New(opts...)
	if _, err := r.Rotate("column:users.email"); err != nil {
		t.Fatal(err)
	}
	sealed, err := r.SealWithPassphrase([]byte(pass))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.dir, name+".keyring"), sealed, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) login(user, pass, addr string) (string, *auth.Session, error) {
	return f.svc.Login(user, []byte(pass), addr)
}

func TestLogin(t *testing.T) {
	f := newFixture(t)
	token, sess, err := f.login("alice", "alice pass", "10.0.0.1")
	if err != nil || token == "" || sess.User != "alice" {
		t.Fatalf("login: %v", err)
	}
	got, ok := f.svc.Session(token)
	if !ok || got.User != "alice" || len(got.Keyring.Purposes()) != 1 {
		t.Fatal("session not found or keyring missing")
	}
	if !bytes.Contains(f.log.Bytes(), []byte(`"event":"auth.login","user":"alice","remote":"10.0.0.1"`)) {
		t.Fatalf("login not audited: %s", f.log)
	}
}

// TestBadLoginsLookAlike: wrong passphrase, unknown user, invalid name and a
// planted unpeppered keyring all give ErrBadLogin, audited as security.
func TestBadLoginsLookAlike(t *testing.T) {
	f := newFixture(t)
	f.addUser(t, "mallory", "chosen", false)
	for _, c := range [][2]string{{"alice", "wrong"}, {"nobody", "x"}, {"../alice", "alice pass"}, {"mallory", "chosen"}} {
		if _, _, err := f.login(c[0], c[1], "10.0.0.2"); !errors.Is(err, auth.ErrBadLogin) {
			t.Errorf("%s: err = %v; want ErrBadLogin", c[0], err)
		}
	}
	if bytes.Count(f.log.Bytes(), []byte(`"severity":"security"`)) != 4 {
		t.Fatalf("failures not audited as security: %s", f.log)
	}
}

// TestLockout: five failures lock the user, even for the right passphrase,
// until the window passes.
func TestLockout(t *testing.T) {
	f := newFixture(t)
	for range 5 {
		_, _, _ = f.login("alice", "wrong", "10.0.0.3")
	}
	if _, _, err := f.login("alice", "alice pass", "10.0.0.3"); !errors.Is(err, auth.ErrLocked) {
		t.Fatalf("after 5 failures: %v", err)
	}
	f.clock.add(16 * time.Minute)
	if _, _, err := f.login("alice", "alice pass", "10.0.0.3"); err != nil {
		t.Fatalf("after the window: %v", err)
	}
}

func TestAddressRateLimit(t *testing.T) {
	f := newFixture(t)
	for i := range 20 {
		_, _, _ = f.login(fmt.Sprintf("user%d", i), "x", "10.0.0.4")
	}
	if _, _, err := f.login("alice", "alice pass", "10.0.0.4"); !errors.Is(err, auth.ErrRateLimited) {
		t.Fatalf("21st attempt from one address: %v", err)
	}
	if _, _, err := f.login("alice", "alice pass", "10.0.0.5"); err != nil {
		t.Fatalf("another address: %v", err)
	}
}

// TestSessionLifetime: idle expiry, extension on use, the absolute limit,
// and keys wiped when a session ends.
func TestSessionLifetime(t *testing.T) {
	f := newFixture(t)
	token, sess, _ := f.login("alice", "alice pass", "10.0.0.6")
	f.clock.add(10 * time.Minute)
	if _, ok := f.svc.Session(token); !ok {
		t.Fatal("session expired before its idle time")
	}
	f.clock.add(16 * time.Minute)
	if _, ok := f.svc.Session(token); ok {
		t.Fatal("idle session still alive")
	}
	if len(sess.Keyring.Purposes()) != 0 {
		t.Fatal("expired session keys not wiped")
	}

	token, _, _ = f.login("alice", "alice pass", "10.0.0.6")
	for range 8 * 6 {
		f.clock.add(10 * time.Minute)
		f.svc.Session(token)
	}
	if _, ok := f.svc.Session(token); ok {
		t.Fatal("session outlived the absolute limit")
	}
}

func TestLogoutAndSweep(t *testing.T) {
	f := newFixture(t)
	token, sess, _ := f.login("alice", "alice pass", "10.0.0.7")
	if !f.svc.Logout(token, "10.0.0.7") || f.svc.Logout(token, "10.0.0.7") {
		t.Fatal("logout must succeed once")
	}
	if _, ok := f.svc.Session(token); ok || len(sess.Keyring.Purposes()) != 0 {
		t.Fatal("session alive or keys kept after logout")
	}
	_, other, _ := f.login("alice", "alice pass", "10.0.0.7")
	f.clock.add(time.Hour)
	f.svc.Sweep()
	if len(other.Keyring.Purposes()) != 0 || !bytes.Contains(f.log.Bytes(), []byte(`"event":"auth.expired"`)) {
		t.Fatal("sweep did not end the expired session")
	}
}

// TestGrantsAtLogin: the session carries the authenticated grants; an
// altered grants file refuses the login and is audited.
func TestGrantsAtLogin(t *testing.T) {
	f := newFixture(t)
	if _, sess, err := f.login("alice", "alice pass", "10.0.0.8"); err != nil || len(sess.Grants.Tables) != 0 {
		t.Fatalf("without a grants file: %v %v", sess, err)
	}
	if err := os.WriteFile(filepath.Join(f.dir, "alice.grants"), []byte(`{"grants":{"user":"alice","tables":{"users":"delete"}},"mac":"AAAA"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.login("alice", "alice pass", "10.0.0.8"); !errors.Is(err, auth.ErrBadLogin) {
		t.Fatalf("altered grants: %v", err)
	}
	if !bytes.Contains(f.log.Bytes(), []byte(`"event":"auth.grants"`)) {
		t.Fatalf("altered grants not audited: %s", f.log)
	}
}

// sealedLogin starts an exchange and seals pass for alice.
func (f *fixture) sealedLogin(t *testing.T, pass string) unsealx.Message {
	t.Helper()
	id, pub, err := f.svc.StartLogin("10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	m, err := unsealx.SealFor(pub, id, unsealx.LoginInfo, "alice", []byte(pass))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// TestLoginExchange: the sealed passphrase logs in once, only for the user
// it was sealed for.
func TestLoginExchange(t *testing.T) {
	f := newFixture(t)
	m := f.sealedLogin(t, "alice pass")
	if _, sess, err := f.svc.LoginExchange("alice", m, "10.0.0.1"); err != nil || sess.User != "alice" {
		t.Fatalf("exchange login: %v", err)
	}
	if _, _, err := f.svc.LoginExchange("alice", m, "10.0.0.1"); !errors.Is(err, auth.ErrExchange) {
		t.Errorf("replayed exchange: %v", err)
	}
	m = f.sealedLogin(t, "alice pass")
	if _, _, err := f.svc.LoginExchange("bob", m, "10.0.0.1"); !errors.Is(err, auth.ErrExchange) {
		t.Errorf("message of alice used for bob: %v", err)
	}
	m = f.sealedLogin(t, "wrong")
	if _, _, err := f.svc.LoginExchange("alice", m, "10.0.0.1"); !errors.Is(err, auth.ErrBadLogin) {
		t.Errorf("wrong passphrase: %v", err)
	}
	f.clock.add(2 * time.Minute)
	if _, _, err := f.svc.LoginExchange("alice", f.sealedLogin(t, "alice pass"), "10.0.0.1"); err != nil {
		t.Errorf("fresh exchange after the clock moved: %v", err)
	}
}

// TestLoginExchangeExpiry: an exchange expires after its TTL.
func TestLoginExchangeExpiry(t *testing.T) {
	f := newFixture(t)
	m := f.sealedLogin(t, "alice pass")
	f.clock.add(61 * time.Second)
	if _, _, err := f.svc.LoginExchange("alice", m, "10.0.0.1"); !errors.Is(err, auth.ErrExchange) {
		t.Errorf("expired exchange: %v", err)
	}
}

// TestLoginStartLimit: one address cannot start unlimited exchanges.
func TestLoginStartLimit(t *testing.T) {
	f := newFixture(t)
	for range 20 {
		if _, _, err := f.svc.StartLogin("10.0.0.9"); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := f.svc.StartLogin("10.0.0.9"); !errors.Is(err, auth.ErrRateLimited) {
		t.Errorf("21st start: %v", err)
	}
	if _, _, err := f.svc.StartLogin("10.0.0.10"); err != nil {
		t.Errorf("other address: %v", err)
	}
	f.clock.add(time.Minute)
	if _, _, err := f.svc.StartLogin("10.0.0.9"); err != nil {
		t.Errorf("after the window: %v", err)
	}
}
