package api_test

import (
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/api"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/metrics"
	"github.com/leecorp-labs/PolyCipherLite/server/locales"
)

// TestMetricsLabels (D49): the API counts requests by the pattern that
// served them, so table names, row keys and user names never reach a label.
func TestMetricsLabels(t *testing.T) {
	reg := metrics.New()
	texts, _ := locales.Load()
	h := api.New(api.Options{Texts: texts, Lang: "en", Metrics: reg})
	for _, path := range []string{"/v1/tables/salaries/rows/ana@example.com", "/v1/db/clinic/tables/notes/find", "/v1/users/bob/revoke", "/nowhere/secret"} {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", path, nil))
	}
	rec := httptest.NewRecorder()
	reg.Handler(nil, false).ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	body, _ := io.ReadAll(rec.Body)
	out := string(body)
	for _, want := range []string{`route="/v1/tables/{table}/rows/{key}"`, `route="/v1/users/{name}/revoke"`, `route="/"`} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s in\n%s", want, out)
		}
	}
	for _, leak := range []string{"salaries", "ana@example.com", "clinic", "bob", "secret"} {
		if strings.Contains(out, leak) {
			t.Errorf("a label shows %q", leak)
		}
	}
}
