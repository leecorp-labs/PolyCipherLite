package gate_test

import (
	"bytes"
	"context"
	"encoding/json"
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
	g, path, dir := userSocket(t)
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

// userSocket serves the socket of a gate whose instance holds an auth
// service over an empty users directory.
func userSocket(t *testing.T) (*gate.Gate, string, string) {
	t.Helper()
	dir := t.TempDir()
	cost := keyring.Argon2Params{Time: 1, MemoryKiB: 8 * 1024, Threads: 1}
	svc, err := auth.New(auth.Config{UsersDir: dir, Pepper: bytes.Repeat([]byte{1}, keyring.MinPepperSize), TTL: time.Minute, Cost: &cost})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	g := gate.New(func(context.Context, []byte) (*state.Runtime, error) { return &state.Runtime{Auth: svc}, nil }, audit.New(&bytes.Buffer{}), nil)
	return g, listen(t, &fixture{g: g}), dir
}

// TestSocketHostileNames: user names built to escape the users directory
// or to inject are refused by unblock and revoke.
func TestSocketHostileNames(t *testing.T) {
	g, path, _ := userSocket(t)
	if err := g.Unseal(t.Context(), []byte("x"), "test", ""); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"../alice", "alice/../../etc/passwd", "/etc/passwd", "alice\x00", "ALICE", "alice'--", `alice"`, "", "."} {
		for _, op := range []string{"unblock", "revoke"} {
			req, _ := json.Marshal(map[string]string{"op": op, "user": bad})
			if r := ask(t, path, string(req)); r["ok"] == true || (r["error"] != "bad_request" && r["error"] != "not_blocked" && r["error"] != "no_access_id") {
				t.Errorf("%s %q: %v", op, bad, r)
			}
		}
	}
}
