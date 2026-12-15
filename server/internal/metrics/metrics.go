// Package metrics keeps the counters of pclited and serves them in the
// Prometheus text format, with the Go profiles (pprof) as an option, on a
// listener apart from the API (ARCHITECTURE D49). Only counts and times:
// labels are route patterns ("/v1/tables/{table}/rows/{key}"), methods,
// status codes, audit event names and database names, never a value, a
// key, a table key or a user name. No third-party library: the text format
// is written here.
package metrics

import (
	"fmt"
	"io"
	"net/http"
	"net/http/pprof"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/audit"
)

// buckets are the upper bounds, in seconds, of the request duration
// histogram.
var buckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

// Sample is one value read when the metrics are scraped.
type Sample struct {
	Name, Help, Type string // Type: "gauge" or "counter"
	Labels           map[string]string
	Value            float64
}

type reqKey struct{ route, method, code string }

type routeKey struct{ route, method string }

type histogram struct {
	counts []uint64 // per bucket, cumulative when written
	sum    float64
	count  uint64
}

type eventKey struct{ event, outcome string }

// Registry keeps the counters; it is safe for concurrent use.
type Registry struct {
	mu        sync.Mutex
	started   time.Time
	requests  map[reqKey]uint64
	durations map[routeKey]*histogram
	events    map[eventKey]uint64
	values    map[string]uint64 // re-encrypted and unreadable values
}

// New returns an empty registry.
func New() *Registry {
	return &Registry{started: time.Now(), requests: map[reqKey]uint64{}, durations: map[routeKey]*histogram{},
		events: map[eventKey]uint64{}, values: map[string]uint64{}}
}

// Middleware counts every request of next by route pattern, method and
// status, and times it. route returns the pattern that serves r.
func (g *Registry) Middleware(route func(*http.Request) string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusWriter{ResponseWriter: w, code: http.StatusOK}
		next.ServeHTTP(rec, r)
		g.request(route(r), r.Method, rec.code, time.Since(start))
	})
}

func (g *Registry) request(route, method string, code int, d time.Duration) {
	if route == "" {
		route = "other"
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.requests[reqKey{route, method, strconv.Itoa(code)}]++
	k := routeKey{route, method}
	h := g.durations[k]
	if h == nil {
		h = &histogram{counts: make([]uint64, len(buckets))}
		g.durations[k] = h
	}
	s := d.Seconds()
	for i, b := range buckets {
		if s <= b {
			h.counts[i]++
			break
		}
	}
	h.sum += s
	h.count++
}

// Audit counts an audit record by event name and outcome; re-encryption
// records also add their counts of values.
func (g *Registry) Audit(r audit.Record) {
	outcome := "ok"
	if r.Error != "" {
		outcome = "error"
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.events[eventKey{r.Event, outcome}]++
	if r.Event == "keys.reencrypt" {
		for _, field := range strings.Fields(r.Detail) {
			name, n, ok := strings.Cut(field, "=")
			if v, err := strconv.ParseUint(n, 10, 64); ok && err == nil && (name == "values" || name == "unreadable") {
				g.values[name] += v
			}
		}
	}
}

// Handler serves /metrics with the counters and the samples of gauges, and
// the Go profiles under /debug/pprof/ when withPprof.
func (g *Registry) Handler(gauges func() []Sample, withPprof bool) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		g.write(w, gauges)
	})
	if withPprof {
		mux.HandleFunc("GET /debug/pprof/", pprof.Index)
		mux.HandleFunc("GET /debug/pprof/cmdline", pprof.Cmdline)
		mux.HandleFunc("GET /debug/pprof/profile", pprof.Profile)
		mux.HandleFunc("GET /debug/pprof/symbol", pprof.Symbol)
		mux.HandleFunc("GET /debug/pprof/trace", pprof.Trace)
	}
	return mux
}

func (g *Registry) write(w io.Writer, gauges func() []Sample) {
	var samples []Sample
	if gauges != nil {
		samples = gauges()
	}
	samples = append(samples, runtimeSamples(g.started)...)
	g.mu.Lock()
	samples = append(samples, g.counterSamples()...)
	hist := g.histogramText()
	g.mu.Unlock()
	writeSamples(w, samples)
	_, _ = io.WriteString(w, hist)
}

// counterSamples returns the counters; the lock is held.
func (g *Registry) counterSamples() []Sample {
	var out []Sample
	for k, v := range g.requests {
		out = append(out, Sample{Name: "pclite_http_requests_total", Help: "API requests by route pattern, method and status.",
			Type: "counter", Labels: map[string]string{"route": k.route, "method": k.method, "code": k.code}, Value: float64(v)})
	}
	for k, v := range g.events {
		out = append(out, Sample{Name: "pclite_audit_events_total", Help: "Audited events by name and outcome (logins, strikes, blocks, administration, data access).",
			Type: "counter", Labels: map[string]string{"event": k.event, "outcome": k.outcome}, Value: float64(v)})
	}
	for _, name := range []string{"values", "unreadable"} {
		out = append(out, Sample{Name: "pclite_reencrypt_" + name + "_total", Help: "Values re-encrypted, and values found unreadable, by re-encryption.",
			Type: "counter", Value: float64(g.values[name])})
	}
	return out
}

// histogramText writes the request duration histogram; the lock is held.
func (g *Registry) histogramText() string {
	keys := make([]routeKey, 0, len(g.durations))
	for k := range g.durations {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		return keys[i].route+keys[i].method < keys[j].route+keys[j].method
	})
	var b strings.Builder
	const name = "pclite_http_request_duration_seconds"
	fmt.Fprintf(&b, "# HELP %s API request duration by route pattern and method.\n# TYPE %s histogram\n", name, name)
	for _, k := range keys {
		h := g.durations[k]
		labels := fmt.Sprintf(`route="%s",method="%s"`, escape(k.route), escape(k.method))
		var cum uint64
		for i, bound := range buckets {
			cum += h.counts[i]
			fmt.Fprintf(&b, "%s_bucket{%s,le=\"%s\"} %d\n", name, labels, strconv.FormatFloat(bound, 'g', -1, 64), cum)
		}
		fmt.Fprintf(&b, "%s_bucket{%s,le=\"+Inf\"} %d\n%s_sum{%s} %g\n%s_count{%s} %d\n", name, labels, h.count, name, labels, h.sum, name, labels, h.count)
	}
	return b.String()
}

func runtimeSamples(started time.Time) []Sample {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	p := ReadProcess()
	return []Sample{
		{Name: "process_cpu_seconds_total", Help: "CPU time used by pclited (user and system).", Type: "counter", Value: p.CPUSeconds},
		{Name: "process_resident_memory_bytes", Help: "Resident memory of pclited.", Type: "gauge", Value: float64(p.RSSBytes)},
		{Name: "process_open_fds", Help: "Open files of pclited.", Type: "gauge", Value: float64(p.OpenFiles)},
		{Name: "go_goroutines", Help: "Goroutines.", Type: "gauge", Value: float64(runtime.NumGoroutine())},
		{Name: "go_memstats_heap_alloc_bytes", Help: "Heap bytes in use.", Type: "gauge", Value: float64(m.HeapAlloc)},
		{Name: "go_memstats_sys_bytes", Help: "Bytes obtained from the system.", Type: "gauge", Value: float64(m.Sys)},
		{Name: "go_gc_cycles_total", Help: "Completed GC cycles.", Type: "counter", Value: float64(m.NumGC)},
		{Name: "pclite_uptime_seconds", Help: "Seconds since pclited started.", Type: "gauge", Value: time.Since(started).Seconds()},
	}
}

// writeSamples writes samples grouped by name, each name once with its
// HELP and TYPE, in a stable order.
func writeSamples(w io.Writer, samples []Sample) {
	sort.SliceStable(samples, func(i, j int) bool {
		if samples[i].Name != samples[j].Name {
			return samples[i].Name < samples[j].Name
		}
		return labelText(samples[i].Labels) < labelText(samples[j].Labels)
	})
	last := ""
	for _, s := range samples {
		if s.Name != last {
			_, _ = fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", s.Name, s.Help, s.Name, s.Type)
			last = s.Name
		}
		_, _ = fmt.Fprintf(w, "%s%s %s\n", s.Name, labelText(s.Labels), strconv.FormatFloat(s.Value, 'g', -1, 64))
	}
}

func labelText(l map[string]string) string {
	if len(l) == 0 {
		return ""
	}
	names := make([]string, 0, len(l))
	for k := range l {
		names = append(names, k)
	}
	sort.Strings(names)
	parts := make([]string, len(names))
	for i, k := range names {
		parts[i] = fmt.Sprintf(`%s="%s"`, k, escape(l[k]))
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func escape(v string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(v)
}

// statusWriter remembers the status code written.
type statusWriter struct {
	http.ResponseWriter
	code int
}

func (s *statusWriter) WriteHeader(code int) {
	s.code = code
	s.ResponseWriter.WriteHeader(code)
}

// Unwrap lets http.ResponseController reach the original writer.
func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }
