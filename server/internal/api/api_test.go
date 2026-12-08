package api_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/api"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/state"
	"github.com/leecorp-labs/PolyCipherLite/server/locales"
)

func handler(t *testing.T, ready bool) http.Handler {
	t.Helper()
	texts, err := locales.Load()
	if err != nil {
		t.Fatal(err)
	}
	return api.New(api.Options{Texts: texts, Lang: "en", Current: func() *state.Runtime {
		if !ready {
			return nil
		}
		return &state.Runtime{}
	}})
}

func do(h http.Handler, method, path, lang string) (*httptest.ResponseRecorder, map[string]any) {
	req := httptest.NewRequest(method, path, strings.NewReader(""))
	if lang != "" {
		req.Header.Set("Accept-Language", lang)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	return rec, body
}

// errorOf returns the code and message of an error body.
func errorOf(body map[string]any) (code, message string) {
	e, _ := body["error"].(map[string]any)
	code, _ = e["code"].(string)
	message, _ = e["message"].(string)
	return code, message
}

func TestHealthAndReady(t *testing.T) {
	if rec, body := do(handler(t, false), "GET", "/healthz", ""); rec.Code != 200 || body["status"] != "ok" {
		t.Fatalf("healthz: %d %v", rec.Code, body)
	}
	if rec, body := do(handler(t, false), "GET", "/readyz", "pt-BR"); rec.Code != 503 || !strings.Contains(fmt.Sprint(body["status"]), "instância") {
		t.Fatalf("readyz before opening: %d %v", rec.Code, body)
	}
	if rec, _ := do(handler(t, true), "GET", "/readyz", ""); rec.Code != 200 {
		t.Fatalf("readyz when open: %d", rec.Code)
	}
}

func TestErrorsAreJSONAndLocalized(t *testing.T) {
	h := handler(t, true)
	rec, body := do(h, "GET", "/nope", "pt-BR,pt;q=0.9")
	if code, msg := errorOf(body); rec.Code != 404 || code != "not_found" || msg != "recurso não encontrado" {
		t.Fatalf("404: %d %v", rec.Code, body)
	}
	rec, body = do(h, "POST", "/healthz", "en")
	if code, msg := errorOf(body); rec.Code != 405 || code != "method_not_allowed" || msg != "method not allowed" ||
		rec.Header().Get("Allow") != "GET" || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("405: %d %v %q", rec.Code, body, rec.Header().Get("Content-Type"))
	}
}

func TestProtectiveHeaders(t *testing.T) {
	rec, _ := do(handler(t, true), "GET", "/healthz", "")
	for name, want := range map[string]string{
		"X-Content-Type-Options":  "nosniff",
		"X-Frame-Options":         "DENY",
		"Cache-Control":           "no-store",
		"Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
	} {
		if got := rec.Header().Get(name); got != want {
			t.Errorf("%s = %q; want %q", name, got, want)
		}
	}
	if !strings.Contains(rec.Header().Get("Strict-Transport-Security"), "max-age=") {
		t.Error("HSTS missing")
	}
}

// TestSealedAnswersNotReady: while sealed, every route that needs the
// instance answers 503 not_ready; health still answers.
func TestSealedAnswersNotReady(t *testing.T) {
	h := handler(t, false)
	for _, c := range [][2]string{{"POST", "/v1/login"}, {"GET", "/v1/session"}, {"POST", "/v1/sql"}, {"GET", "/v1/tables/users/rows/1"}, {"POST", "/v1/tables/users/find"}} {
		rec, body := do(h, c[0], c[1], "")
		if code, _ := errorOf(body); rec.Code != 503 || code != "not_ready" {
			t.Errorf("%s %s: %d %v", c[0], c[1], rec.Code, body)
		}
	}
	if rec, _ := do(h, "GET", "/healthz", ""); rec.Code != 200 {
		t.Errorf("healthz while sealed: %d", rec.Code)
	}
}
