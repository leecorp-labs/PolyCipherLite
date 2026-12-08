package api_test

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/internal/unsealx"
)

// exchangeBody runs POST /v1/login/start and seals pass for user (sealFor
// is the user the message is bound to).
func exchangeBody(t *testing.T, h http.Handler, user, sealFor, pass string) string {
	t.Helper()
	code, body := send(h, call{method: "POST", path: "/v1/login/start"})
	id, _ := body["id"].(string)
	pub, err := base64.StdEncoding.DecodeString(fmt.Sprint(body["public_key"]))
	if code != 200 || id == "" || err != nil {
		t.Fatalf("login start: %d %v", code, body)
	}
	m, err := unsealx.SealFor(pub, id, unsealx.LoginInfo, sealFor, []byte(pass))
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.StdEncoding.EncodeToString
	return fmt.Sprintf(`{"user":%q,"id":%q,"public_key":%q,"nonce":%q,"ciphertext":%q}`,
		user, m.ID, b64(m.PublicKey), b64(m.Nonce), b64(m.Ciphertext))
}

// TestLoginExchangeAPI: with the plain login off only the exchange works;
// the message works once and only for the user it was sealed for.
func TestLoginExchangeAPI(t *testing.T) {
	h := newLoginHandler(t, true, false)
	body := exchangeBody(t, h, "alice", "alice", "alice pass")
	code, res := send(h, call{method: "POST", path: "/v1/login", body: body})
	if token, _ := res["token"].(string); code != 200 || token == "" {
		t.Fatalf("exchange login: %d %v", code, res)
	}
	if code, res = send(h, call{method: "POST", path: "/v1/login", body: body}); code != 400 || codeOf(res) != "bad_login_exchange" {
		t.Errorf("replay: %d %v", code, res)
	}
	other := exchangeBody(t, h, "bob", "alice", "alice pass")
	if code, res = send(h, call{method: "POST", path: "/v1/login", body: other}); code != 400 || codeOf(res) != "bad_login_exchange" {
		t.Errorf("message of alice sent as bob: %d %v", code, res)
	}
	wrong := exchangeBody(t, h, "alice", "alice", "wrong")
	if code, res = send(h, call{method: "POST", path: "/v1/login", body: wrong}); code != 401 || codeOf(res) != "bad_login" {
		t.Errorf("wrong passphrase: %d %v", code, res)
	}
}

// TestLoginPlaintextOff: with PCLITE_LOGIN_PLAINTEXT=off the plain
// passphrase is refused, in the client's language.
func TestLoginPlaintextOff(t *testing.T) {
	h := newLoginHandler(t, true, false)
	code, res := send(h, call{method: "POST", path: "/v1/login", body: `{"user":"alice","passphrase":"alice pass"}`, lang: "pt-BR"})
	if code != 403 || codeOf(res) != "login_plaintext_off" || msgOf(res) == "" {
		t.Fatalf("plaintext login: %d %v", code, res)
	}
	mixed := `{"user":"alice","passphrase":"x","id":"a","public_key":"","nonce":"","ciphertext":""}`
	if code, _ = send(h, call{method: "POST", path: "/v1/login", body: mixed}); code != 400 {
		t.Errorf("passphrase and exchange together: %d", code)
	}
	if code, _ = send(h, call{method: "POST", path: "/v1/login", body: `{"user":"alice"}`}); code != 400 {
		t.Errorf("no credential: %d", code)
	}
}

// TestLoginBothForms: with the plain login on (the default) the old format
// and the exchange both work.
func TestLoginBothForms(t *testing.T) {
	h := loginHandler(t, true)
	if code, res := send(h, call{method: "POST", path: "/v1/login", body: `{"user":"alice","passphrase":"alice pass"}`}); code != 200 {
		t.Errorf("plain: %d %v", code, res)
	}
	if code, res := send(h, call{method: "POST", path: "/v1/login", body: exchangeBody(t, h, "alice", "alice", "alice pass")}); code != 200 {
		t.Errorf("exchange: %d %v", code, res)
	}
}

func codeOf(body map[string]any) string {
	c, _ := errorOf(body)
	return c
}
