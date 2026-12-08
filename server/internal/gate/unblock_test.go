package gate_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/audit"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/auth"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/gate"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/state"
)

// TestSocketUnblock: the socket lifts a user's block while the instance is
// open.
func TestSocketUnblock(t *testing.T) {
	dir := t.TempDir()
	cost := keyring.Argon2Params{Time: 1, MemoryKiB: 8 * 1024, Threads: 1}
	svc, err := auth.New(auth.Config{UsersDir: dir, Pepper: bytes.Repeat([]byte{1}, keyring.MinPepperSize), TTL: time.Minute, Cost: &cost})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	g := gate.New(func(context.Context, []byte) (*state.Runtime, error) { return &state.Runtime{Auth: svc}, nil }, audit.New(&bytes.Buffer{}), nil)
	f := &fixture{g: g}
	path := listen(t, f)
	if r := ask(t, path, `{"op":"unblock","user":"alice"}`); r["error"] != "not_open" {
		t.Fatalf("sealed: %v", r)
	}
	if err := g.Unseal(t.Context(), []byte("x"), "test", ""); err != nil {
		t.Fatal(err)
	}
	if r := ask(t, path, `{"op":"unblock","user":"alice"}`); r["error"] != "not_blocked" {
		t.Fatalf("free user: %v", r)
	}
	if r := ask(t, path, `{"op":"revoke","user":"alice"}`); r["error"] != "no_access_id" {
		t.Fatalf("revoke without grants: %v", r)
	}
	if r := ask(t, path, `{"op":"unblock","user":"../x"}`); r["error"] != "bad_request" {
		t.Fatalf("bad name: %v", r)
	}
	marker := filepath.Join(dir, "alice.blocked")
	if err := os.WriteFile(marker, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := ask(t, path, `{"op":"unblock","user":"alice"}`); r["ok"] != true {
		t.Fatalf("unblock: %v", r)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Errorf("marker still there: %v", err)
	}
}
