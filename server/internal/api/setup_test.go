package api_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/internal/unsealx"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/api"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/setup"
	"github.com/leecorp-labs/PolyCipherLite/server/locales"
)

// fakeSetup creates the files with the real setup and counts openings.
type fakeSetup struct {
	inst   *setup.Instance
	opened int
}

func (f *fakeSetup) Needed() bool { return f.inst.Needed() }

func (f *fakeSetup) Create(_ context.Context, unseal, admin, pass []byte, _ string) error {
	if err := f.inst.Create(unseal, admin, pass); err != nil {
		return err
	}
	f.opened++
	return nil
}

func setupHandler(t *testing.T) (http.Handler, *fakeSetup) {
	t.Helper()
	texts, err := locales.Load()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	c := keyring.Argon2Params{Time: 1, MemoryKiB: 8 * 1024, Threads: 1}
	f := &fakeSetup{inst: &setup.Instance{KeyringFile: filepath.Join(dir, "server.keyring"), UsersDir: filepath.Join(dir, "users"),
		FilePurposes: []string{"file:app"}, Cost: &c}}
	return api.New(api.Options{Texts: texts, Lang: "en", Setup: f}), f
}

// sealedSetup seals the passphrases for a key of /v1/setup/start, bound to
// bind, as the setup page does.
func sealedSetup(t *testing.T, h http.Handler, admin, bind, unseal, pass string) string {
	t.Helper()
	code, start := send(h, call{method: "POST", path: "/v1/setup/start"})
	if code != 200 {
		t.Fatalf("start: %d %v", code, start)
	}
	pub, _ := base64.StdEncoding.DecodeString(start["public_key"].(string))
	payload, _ := json.Marshal(map[string]string{"unseal": unseal, "admin": pass})
	m, err := unsealx.SealFor(pub, start["id"].(string), unsealx.SetupInfo, bind, payload)
	if err != nil {
		t.Fatal(err)
	}
	b := base64.StdEncoding.EncodeToString
	return fmt.Sprintf(`{"admin":%q,"id":%q,"public_key":%q,"nonce":%q,"ciphertext":%q}`, admin, m.ID, b(m.PublicKey), b(m.Nonce), b(m.Ciphertext))
}

const (
	setupUnseal = "unseal passphrase of 24 chars"
	setupAdmin  = "admin passphrase 01"
)

// TestSetupRoutes (ARCHITECTURE D40): a new instance is set up once; the
// passphrases go sealed and bound to the administrator name; weak ones,
// another binding and a second setup are refused.
func TestSetupRoutes(t *testing.T) {
	h, f := setupHandler(t)
	if code, out := send(h, call{method: "GET", path: "/v1/setup"}); code != 200 || out["needed"] != true {
		t.Fatalf("needed: %d %v", code, out)
	}
	for name, try := range map[string][2]string{
		"weak unseal":   {sealedSetup(t, h, "admin", "admin", "short", setupAdmin), "weak_passphrase"},
		"weak admin":    {sealedSetup(t, h, "admin", "admin", setupUnseal, "short"), "weak_passphrase"},
		"other binding": {sealedSetup(t, h, "admin", "mallory", setupUnseal, setupAdmin), "bad_secret"},
		"bad name":      {sealedSetup(t, h, "../x", "../x", setupUnseal, setupAdmin), "bad_user_name"},
		"no exchange":   {`{"admin":"admin","id":"x","public_key":"","nonce":"","ciphertext":""}`, "bad_secret"},
	} {
		code, out := send(h, call{method: "POST", path: "/v1/setup", body: try[0]})
		if got, _ := errorOf(out); code/100 != 4 || got != try[1] {
			t.Errorf("%s: %d %v", name, code, out)
		}
	}
	body := sealedSetup(t, h, "admin", "admin", setupUnseal, setupAdmin)
	if code, out := send(h, call{method: "POST", path: "/v1/setup", body: body}); code != 201 || f.opened != 1 {
		t.Fatalf("setup: %d %v", code, out)
	}
	if code, out := send(h, call{method: "GET", path: "/v1/setup"}); code != 200 || out["needed"] != false {
		t.Fatalf("after: %d %v", code, out)
	}
	if code, out := send(h, call{method: "POST", path: "/v1/setup/start"}); code != 409 {
		t.Fatalf("start after setup: %d %v", code, out)
	}
	if code, _ := send(h, call{method: "POST", path: "/v1/setup", body: body}); code != 409 || f.opened != 1 {
		t.Fatalf("second setup: %d", code)
	}
}

// TestNoSetupRoutes: without PCLITE_WEB_SETUP there are no setup routes.
func TestNoSetupRoutes(t *testing.T) {
	if code, _ := send(handler(t, false), call{method: "GET", path: "/v1/setup"}); code != 404 {
		t.Fatalf("setup route without web setup: %d", code)
	}
}
