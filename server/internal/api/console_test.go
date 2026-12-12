package api_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/api"
	"github.com/leecorp-labs/PolyCipherLite/server/locales"
)

func consoleHandler(t *testing.T, on bool) http.Handler {
	t.Helper()
	texts, err := locales.Load()
	if err != nil {
		t.Fatal(err)
	}
	return api.New(api.Options{Texts: texts, Lang: "en", WebConsole: on})
}

func get(h http.Handler, path, lang string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", path, nil)
	if lang != "" {
		req.Header.Set("Accept-Language", lang)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// TestConsoleFiles: the page and its files are served with their types and
// a CSP that allows only this server; nothing else is served.
func TestConsoleFiles(t *testing.T) {
	h := consoleHandler(t, true)
	for path, ctype := range map[string]string{
		"/console/":            "text/html",
		"/console/console.js":  "text/javascript",
		"/console/exchange.js": "text/javascript",
		"/console/console.css": "text/css",
		"/console/unseal.html": "text/html",
		"/console/unseal.js":   "text/javascript",
		"/console/setup.html":  "text/html",
		"/console/setup.js":    "text/javascript",
	} {
		rec := get(h, path, "")
		csp := rec.Header().Get("Content-Security-Policy")
		if rec.Code != 200 || !strings.HasPrefix(rec.Header().Get("Content-Type"), ctype) ||
			!strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe") {
			t.Errorf("%s: %d %q %q", path, rec.Code, rec.Header().Get("Content-Type"), csp)
		}
	}
}

// TestConsoleHiddenWins: elements marked hidden (the administrator's form)
// stay hidden whatever display their class sets.
func TestConsoleHiddenWins(t *testing.T) {
	if css := get(consoleHandler(t, true), "/console/console.css", "").Body.String(); !strings.Contains(css, "[hidden] { display: none !important; }") {
		t.Error("console.css lets a class show a hidden element")
	}
}

// TestConsoleRefusals: no inline code, nothing outside the console files.
func TestConsoleRefusals(t *testing.T) {
	h := consoleHandler(t, true)
	if body := get(h, "/console/", "").Body.String(); strings.Contains(body, "<script>") || strings.Contains(body, "style=") || strings.Contains(body, "http") {
		t.Error("index.html has inline code or an external reference")
	}
	for _, path := range []string{"/console/none.js", "/console/web.go", "/console/..%2fweb.go", "/console/static/index.html"} {
		if rec := get(h, path, ""); rec.Code != 404 {
			t.Errorf("%s: %d", path, rec.Code)
		}
	}
	if rec := get(h, "/console", ""); rec.Code != 301 || rec.Header().Get("Location") != "/console/" {
		t.Errorf("redirect: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if rec := get(consoleHandler(t, false), "/console/", ""); rec.Code != 404 {
		t.Errorf("console off: %d", rec.Code)
	}
}

// TestConsoleTexts: the page texts come from the locale files, in the
// client's language, and only the "web." keys.
func TestConsoleTexts(t *testing.T) {
	rec := get(consoleHandler(t, true), "/console/texts.json", "pt-BR,pt;q=0.9")
	var texts map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &texts); err != nil || texts["web.run"] != "Executar" {
		t.Fatalf("texts: %v %v", texts, err)
	}
	for k := range texts {
		if !strings.HasPrefix(k, "web.") {
			t.Errorf("leaked key %s", k)
		}
	}
}
