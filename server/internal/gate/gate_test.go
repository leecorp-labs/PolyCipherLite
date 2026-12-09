package gate_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/audit"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/gate"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/state"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

// fixture: the passphrase "right" opens; closes counts Close calls.
type fixture struct {
	g      *gate.Gate
	clock  *clock
	log    *bytes.Buffer
	closes int
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{clock: &clock{t: time.Unix(1_800_000_000, 0)}, log: &bytes.Buffer{}}
	open := func(_ context.Context, pass []byte) (*state.Runtime, error) {
		if string(pass) != "right" {
			return nil, keyring.ErrWrongKey
		}
		return &state.Runtime{Close: func() { f.closes++ }}, nil
	}
	f.g = gate.New(open, audit.New(f.log), f.clock.now)
	return f
}

func TestUnseal(t *testing.T) {
	f := newFixture(t)
	if f.g.Current() != nil {
		t.Fatal("a new gate must be sealed")
	}
	if err := f.g.Unseal(context.Background(), []byte("right"), "socket", ""); err != nil || f.g.Current() == nil {
		t.Fatalf("unseal: %v", err)
	}
	if err := f.g.Unseal(context.Background(), []byte("right"), "socket", ""); !errors.Is(err, gate.ErrAlreadyOpen) {
		t.Fatalf("second unseal: %v", err)
	}
}

func TestSeal(t *testing.T) {
	f := newFixture(t)
	_ = f.g.Unseal(context.Background(), []byte("right"), "socket", "")
	if !f.g.Seal("socket", "") || f.g.Current() != nil || f.closes != 1 {
		t.Fatal("seal did not close the runtime")
	}
	if f.g.Seal("socket", "") {
		t.Fatal("sealing a sealed gate reported success")
	}
	for _, event := range []string{"seal.unseal", "seal.seal"} {
		if !bytes.Contains(f.log.Bytes(), []byte(`"event":"`+event+`"`)) {
			t.Fatalf("%s not audited: %s", event, f.log)
		}
	}
}

// TestProgressiveDelay: each failure doubles the wait before the next try.
func TestProgressiveDelay(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if err := f.g.Unseal(ctx, []byte("wrong"), "web", "10.0.0.1"); !errors.Is(err, gate.ErrBadPassphrase) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	if err := f.g.Unseal(ctx, []byte("right"), "web", "10.0.0.1"); !errors.Is(err, gate.ErrWait) {
		t.Fatalf("during the delay: %v", err)
	}
	f.clock.add(time.Second)
	_ = f.g.Unseal(ctx, []byte("wrong"), "web", "10.0.0.1")
	f.clock.add(time.Second)
	if err := f.g.Unseal(ctx, []byte("right"), "web", "10.0.0.1"); !errors.Is(err, gate.ErrWait) {
		t.Fatalf("second delay should be 2s: %v", err)
	}
	f.clock.add(time.Second)
	if err := f.g.Unseal(ctx, []byte("right"), "web", "10.0.0.1"); err != nil {
		t.Fatalf("after the delay: %v", err)
	}
	if !bytes.Contains(f.log.Bytes(), []byte(`"severity":"security"`)) {
		t.Fatalf("failures not audited as security: %s", f.log)
	}
}

func ask(t *testing.T, path, line string) map[string]any {
	t.Helper()
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write([]byte(line + "\n")); err != nil {
		t.Fatal(err)
	}
	var reply map[string]any
	if err := json.NewDecoder(bufio.NewReader(conn)).Decode(&reply); err != nil {
		t.Fatal(err)
	}
	return reply
}

// listen starts the socket of f and returns its path.
func listen(t *testing.T, f *fixture) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	path := filepath.Join(t.TempDir(), "unseal.sock")
	if _, err := f.g.Listen(ctx, path); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSocketModeAndStatus(t *testing.T) {
	path := listen(t, newFixture(t))
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode %v", info.Mode().Perm())
	}
	if r := ask(t, path, `{"op":"status"}`); r["ok"] != true || r["open"] != false {
		t.Fatalf("status: %v", r)
	}
	if r := ask(t, path, `not json`); r["error"] != "bad_request" {
		t.Fatalf("bad request: %v", r)
	}
}

func TestSocketUnsealAndSeal(t *testing.T) {
	f := newFixture(t)
	path := listen(t, f)
	if r := ask(t, path, `{"op":"unseal","passphrase":"wrong"}`); r["ok"] != false || r["error"] != "bad_passphrase" {
		t.Fatalf("wrong passphrase: %v", r)
	}
	f.clock.add(time.Minute)
	if r := ask(t, path, `{"op":"unseal","passphrase":"right"}`); r["open"] != true || f.g.Current() == nil {
		t.Fatalf("unseal: %v", r)
	}
	if r := ask(t, path, `{"op":"seal"}`); r["ok"] != true || f.g.Current() != nil {
		t.Fatalf("seal: %v", r)
	}
}

// TestEnable: enabling the seal stores the new passphrase through the
// runtime and closes the instance; it needs an open instance.
func TestEnable(t *testing.T) {
	f := newFixture(t)
	if err := f.g.Enable([]byte("new"), "socket", ""); !errors.Is(err, gate.ErrNotOpen) {
		t.Fatalf("enable while sealed: %v", err)
	}
	var stored string
	open := func(context.Context, []byte) (*state.Runtime, error) {
		return &state.Runtime{Close: func() { f.closes++ }, Enable: func(p []byte) error { stored = string(p); return nil }}, nil
	}
	g := gate.New(open, audit.New(f.log), f.clock.now)
	_ = g.Unseal(context.Background(), []byte("any"), "file", "")
	if err := g.Enable([]byte("new sealed passphrase, long enough"), "socket", ""); err != nil {
		t.Fatal(err)
	}
	if stored != "new sealed passphrase, long enough" || g.Current() != nil || f.closes != 1 {
		t.Fatalf("enable: stored=%q open=%v closes=%d", stored, g.Current() != nil, f.closes)
	}
	if !bytes.Contains(f.log.Bytes(), []byte(`"event":"seal.enable"`)) {
		t.Fatalf("enable not audited: %s", f.log)
	}
}

func TestSocketEnable(t *testing.T) {
	f := newFixture(t)
	path := listen(t, f)
	if r := ask(t, path, `{"op":"enable","passphrase":"x"}`); r["error"] != "not_open" {
		t.Fatalf("enable while sealed: %v", r)
	}
	if r := ask(t, path, `{"op":"enable"}`); r["error"] != "bad_request" {
		t.Fatalf("enable without passphrase: %v", r)
	}
}

// TestEnableRefusesShortPassphrase: the socket applies the same length rule
// as pclite to a new sealed passphrase, and the instance stays open.
func TestEnableRefusesShortPassphrase(t *testing.T) {
	f := newFixture(t)
	if err := f.g.Unseal(context.Background(), []byte("right"), "socket", ""); err != nil {
		t.Fatal(err)
	}
	path := listen(t, f)
	if r := ask(t, path, `{"op":"enable","passphrase":"twenty-three characters"}`); r["error"] != "weak_passphrase" || f.g.Current() == nil {
		t.Fatalf("short sealed passphrase: %v", r)
	}
}
