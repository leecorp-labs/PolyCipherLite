package api_test

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/api"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/auth"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/state"
	"github.com/leecorp-labs/PolyCipherLite/server/locales"
)

var cost = keyring.Argon2Params{Time: 1, MemoryKiB: 8 * 1024, Threads: 1}

// loginHandler serves the API with user "alice" / "alice pass", with the
// plaintext login allowed.
func loginHandler(t *testing.T, ready bool) http.Handler {
	t.Helper()
	return newLoginHandler(t, ready, true)
}

func newLoginHandler(t *testing.T, ready, plaintext bool) http.Handler {
	t.Helper()
	pepper := bytes.Repeat([]byte{3}, keyring.MinPepperSize)
	dir := t.TempDir()
	r := keyring.New(keyring.WithPepper(pepper), keyring.WithArgon2Params(cost))
	if _, err := r.Rotate("column:users.email"); err != nil {
		t.Fatal(err)
	}
	sealed, _ := r.SealWithPassphrase([]byte("alice pass"))
	if err := os.WriteFile(filepath.Join(dir, "alice.keyring"), sealed, 0o600); err != nil {
		t.Fatal(err)
	}
	svc, err := auth.New(auth.Config{UsersDir: dir, Pepper: pepper, TTL: 15 * time.Minute, Cost: &cost})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(svc.Close)
	texts, _ := locales.Load()
	rt := &state.Runtime{Auth: svc}
	return api.New(api.Options{Texts: texts, Lang: "en", LoginPlaintext: plaintext, Current: func() *state.Runtime {
		if !ready {
			return nil
		}
		return rt
	}})
}

type call struct {
	method, path, body, token, lang, xff string
	mtls                                 bool
}

func send(h http.Handler, c call) (int, map[string]any) {
	req := httptest.NewRequest(c.method, c.path, strings.NewReader(c.body))
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if c.lang != "" {
		req.Header.Set("Accept-Language", c.lang)
	}
	if c.xff != "" {
		req.Header.Set("X-Forwarded-For", c.xff)
	}
	if c.mtls {
		req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{}}}}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	return rec.Code, body
}

func TestLoginSessionLogout(t *testing.T) {
	h := loginHandler(t, true)
	code, body := send(h, call{method: "POST", path: "/v1/login", body: `{"user":"alice","passphrase":"alice pass"}`})
	token, _ := body["token"].(string)
	if code != 200 || token == "" || body["expires_at"] == nil {
		t.Fatalf("login: %d %v", code, body)
	}
	code, body = send(h, call{method: "GET", path: "/v1/session", token: token})
	if code != 200 || body["user"] != "alice" || fmt.Sprint(body["purposes"]) != "[column:users.email]" {
		t.Fatalf("session: %d %v", code, body)
	}
	if code, _ = send(h, call{method: "POST", path: "/v1/logout", token: token}); code != 204 {
		t.Fatalf("logout: %d", code)
	}
	if code, body = send(h, call{method: "GET", path: "/v1/session", token: token, lang: "pt-BR"}); code != 401 || msgOf(body) != "sessão ausente, inválida ou expirada" {
		t.Fatalf("session after logout: %d %v", code, body)
	}
}

func TestLoginRejections(t *testing.T) {
	h := loginHandler(t, true)
	cases := []struct {
		body string
		code int
		msg  string
	}{
		{`{"user":"alice","passphrase":"wrong"}`, 401, "invalid user or passphrase"},
		{`{"user":"ghost","passphrase":"x"}`, 401, "invalid user or passphrase"},
		{`not json`, 400, "invalid request"},
		{`{"user":"alice","passphrase":"x","extra":1}`, 400, "invalid request"},
		{`{"user":"alice"}`, 400, "invalid request"},
	}
	for _, c := range cases {
		if code, body := send(h, call{method: "POST", path: "/v1/login", body: c.body}); code != c.code || msgOf(body) != c.msg {
			t.Errorf("%s: %d %v", c.body, code, body)
		}
	}
	if code, _ := send(h, call{method: "GET", path: "/v1/session", token: "forged"}); code != 401 {
		t.Errorf("forged token: %d", code)
	}
	if code, _ := send(loginHandler(t, false), call{method: "POST", path: "/v1/login", body: `{"user":"alice","passphrase":"alice pass"}`}); code != 503 {
		t.Errorf("login before the instance opens: %d", code)
	}
}

// TestForwardedForTrust: X-Forwarded-For counts only from a client with a
// verified certificate; otherwise forged values cannot dodge the limit.
func TestForwardedForTrust(t *testing.T) {
	h := loginHandler(t, true)
	for i := range 20 {
		send(h, call{method: "POST", path: "/v1/login", body: fmt.Sprintf(`{"user":"u%d","passphrase":"x"}`, i), xff: fmt.Sprintf("10.1.0.%d", i)})
	}
	if code, _ := send(h, call{method: "POST", path: "/v1/login", body: `{"user":"alice","passphrase":"alice pass"}`, xff: "10.9.9.9"}); code != 429 {
		t.Fatalf("forged X-Forwarded-For dodged the limit: %d", code)
	}

	h = loginHandler(t, true)
	for i := range 20 {
		send(h, call{method: "POST", path: "/v1/login", body: fmt.Sprintf(`{"user":"u%d","passphrase":"x"}`, i), xff: fmt.Sprintf("10.1.0.%d", i), mtls: true})
	}
	if code, _ := send(h, call{method: "POST", path: "/v1/login", body: `{"user":"alice","passphrase":"alice pass"}`, xff: "10.9.9.9", mtls: true}); code != 200 {
		t.Fatalf("addresses from the verified proxy not honored: %d", code)
	}
}

func msgOf(body map[string]any) string {
	_, msg := errorOf(body)
	return msg
}
