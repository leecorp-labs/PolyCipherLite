package metrics_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/audit"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/metrics"
)

func scrape(t *testing.T, h http.Handler, path string) (int, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
	body, _ := io.ReadAll(rec.Body)
	return rec.Code, string(body)
}

// TestRegistry (ARCHITECTURE D49): requests are counted and timed by route
// pattern, audit events by name and outcome, re-encrypted values by count;
// gauges are read at each scrape; the Go profiles are served only on.
func TestRegistry(t *testing.T) {
	reg := metrics.New()
	app := reg.Middleware(func(*http.Request) string { return "/v1/tables/{table}/rows/{key}" },
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	for range 3 {
		app.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/v1/tables/patients/rows/ana", nil))
	}
	reg.Audit(audit.Record{Event: "auth.login", User: "ana"})
	reg.Audit(audit.Record{Event: "auth.login", User: "bob", Error: "refused"})
	reg.Audit(audit.Record{Event: "keys.reencrypt", Detail: "main.patients values=40 unreadable=2 done=true"})

	gauge := func() []metrics.Sample {
		return []metrics.Sample{{Name: "pclite_sealed", Help: "seal", Type: "gauge", Value: 0}}
	}
	code, out := scrape(t, reg.Handler(gauge, false), "/metrics")
	for _, want := range []string{
		`pclite_http_requests_total{code="403",method="GET",route="/v1/tables/{table}/rows/{key}"} 3`,
		`pclite_http_request_duration_seconds_count{route="/v1/tables/{table}/rows/{key}",method="GET"} 3`,
		`pclite_audit_events_total{event="auth.login",outcome="ok"} 1`,
		`pclite_audit_events_total{event="auth.login",outcome="error"} 1`,
		`pclite_reencrypt_values_total 40`,
		`pclite_reencrypt_unreadable_total 2`,
		`pclite_sealed 0`,
		`# TYPE go_goroutines gauge`,
	} {
		if code != 200 || !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	for _, leak := range []string{"patients", "ana", "bob"} {
		if strings.Contains(out, leak) {
			t.Errorf("the metrics show %q", leak)
		}
	}
	if code, _ := scrape(t, reg.Handler(gauge, false), "/debug/pprof/"); code != 404 {
		t.Errorf("pprof served while off: %d", code)
	}
	if code, _ := scrape(t, reg.Handler(gauge, true), "/debug/pprof/"); code != 200 {
		t.Errorf("pprof not served while on: %d", code)
	}
}
