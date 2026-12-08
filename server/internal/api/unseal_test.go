package api_test

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/internal/unsealx"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/api"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/gate"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/state"
	"github.com/leecorp-labs/PolyCipherLite/server/locales"
)

// sealedHandler serves the API in sealed mode; "right" opens the gate.
func sealedHandler(t *testing.T) (http.Handler, *gate.Gate) {
	t.Helper()
	g := gate.New(func(_ context.Context, pass []byte) (*state.Runtime, error) {
		if string(pass) != "right" {
			return nil, keyring.ErrWrongKey
		}
		return &state.Runtime{}, nil
	}, nil, nil)
	texts, _ := locales.Load()
	return api.New(api.Options{Texts: texts, Lang: "en", Current: g.Current, Gate: g}), g
}

func remoteUnseal(t *testing.T, h http.Handler, pass string) (int, map[string]any) {
	t.Helper()
	code, start := send(h, call{method: "POST", path: "/v1/unseal/start"})
	if code != 200 {
		return code, start
	}
	serverPub, _ := base64.StdEncoding.DecodeString(start["public_key"].(string))
	id := start["id"].(string)
	m, err := unsealx.Seal(serverPub, id, []byte(pass))
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.StdEncoding.EncodeToString
	return send(h, call{method: "POST", path: "/v1/unseal", body: fmt.Sprintf(
		`{"id":%q,"public_key":%q,"nonce":%q,"ciphertext":%q}`, m.ID, b64(m.PublicKey), b64(m.Nonce), b64(m.Ciphertext))})
}

func TestRemoteUnseal(t *testing.T) {
	h, g := sealedHandler(t)
	if code, body := remoteUnseal(t, h, "wrong"); code != 401 || msgOf(body) != "wrong passphrase" {
		t.Fatalf("wrong passphrase: %d %v", code, body)
	}
	if code, body := remoteUnseal(t, h, "right"); code != 429 {
		t.Fatalf("during the delay: %d %v", code, body)
	}
	g2h, g2 := sealedHandler(t)
	if code, body := remoteUnseal(t, g2h, "right"); code != 204 || g2.Current() == nil {
		t.Fatalf("unseal: %d %v", code, body)
	}
	if code, _ := send(g2h, call{method: "POST", path: "/v1/unseal/start"}); code != 409 {
		t.Fatalf("start while open: %d", code)
	}
	if code, _ := send(h, call{method: "POST", path: "/v1/unseal", body: `{"id":"x","public_key":"!","nonce":"","ciphertext":""}`}); code != 400 {
		t.Fatalf("malformed: %d", code)
	}
	_ = g
}

func TestUnsealRoutesOnlyWhenSealedMode(t *testing.T) {
	texts, _ := locales.Load()
	h := api.New(api.Options{Texts: texts, Lang: "en", Current: func() *state.Runtime { return &state.Runtime{} }})
	if code, _ := send(h, call{method: "POST", path: "/v1/unseal/start"}); code != 404 {
		t.Fatalf("unseal route without the gate: %d", code)
	}
}
