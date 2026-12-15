package metrics

import (
	"runtime"
	"sort"
	"strings"
	"time"
)

// Snapshot is the summary the web console shows (ARCHITECTURE D49): the
// cost of the process and how the API is used, from the same counters as
// the Prometheus text. Counts and times only.
type Snapshot struct {
	UptimeSeconds float64     `json:"uptime_seconds"`
	Process       Process     `json:"process"`
	HeapBytes     uint64      `json:"heap_bytes"`
	SysBytes      uint64      `json:"sys_bytes"`
	Goroutines    int         `json:"goroutines"`
	GCCycles      uint32      `json:"gc_cycles"`
	Requests      Requests    `json:"requests"`
	Routes        []RouteStat `json:"routes"`
	Events        Events      `json:"events"`
}

// Requests counts the API requests by class of status.
type Requests struct {
	Total        uint64 `json:"total"`
	ClientErrors uint64 `json:"client_errors"` // 4xx
	ServerErrors uint64 `json:"server_errors"` // 5xx
}

// RouteStat is the use and latency of one route pattern and method.
type RouteStat struct {
	Route  string  `json:"route"`
	Method string  `json:"method"`
	Count  uint64  `json:"count"`
	AvgMs  float64 `json:"avg_ms"`
	P95Ms  float64 `json:"p95_ms"` // upper bound of the bucket holding the 95th percentile
}

// Events counts the audited events that tell how the instance is used.
type Events struct {
	Logins         uint64 `json:"logins"`
	LoginsRefused  uint64 `json:"logins_refused"`
	APIKeysRefused uint64 `json:"api_keys_refused"`
	Strikes        uint64 `json:"strikes"`
	Blocks         uint64 `json:"blocks"`
	Reencrypted    uint64 `json:"reencrypted_values"`
	Unreadable     uint64 `json:"unreadable_values"`
	AdminActions   uint64 `json:"admin_actions"`
	AdminRefused   uint64 `json:"admin_refused"`
}

// maxRoutes is how many routes the snapshot lists, the most used first.
const maxRoutes = 15

// Snapshot returns the summary at this moment.
func (g *Registry) Snapshot() Snapshot {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	s := Snapshot{UptimeSeconds: time.Since(g.started).Seconds(), Process: ReadProcess(), HeapBytes: m.HeapAlloc,
		SysBytes: m.Sys, Goroutines: runtime.NumGoroutine(), GCCycles: m.NumGC}
	g.mu.Lock()
	defer g.mu.Unlock()
	for k, v := range g.requests {
		s.Requests.Total += v
		switch {
		case k.code >= "500":
			s.Requests.ServerErrors += v
		case k.code >= "400":
			s.Requests.ClientErrors += v
		}
	}
	s.Routes = g.routeStats()
	s.Events = g.eventCounts()
	return s
}

// routeStats lists the most used routes; the lock is held.
func (g *Registry) routeStats() []RouteStat {
	out := make([]RouteStat, 0, len(g.durations))
	for k, h := range g.durations {
		if h.count == 0 {
			continue
		}
		out = append(out, RouteStat{Route: k.route, Method: k.method, Count: h.count,
			AvgMs: h.sum / float64(h.count) * 1000, P95Ms: h.quantile(0.95) * 1000})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Route+out[i].Method < out[j].Route+out[j].Method
	})
	if len(out) > maxRoutes {
		out = out[:maxRoutes]
	}
	return out
}

// quantile is the upper bound of the bucket where the q-th share of the
// requests falls (the last bound when it is past every bucket).
func (h *histogram) quantile(q float64) float64 {
	want := q * float64(h.count)
	var cum uint64
	for i, b := range buckets {
		cum += h.counts[i]
		if float64(cum) >= want {
			return b
		}
	}
	return buckets[len(buckets)-1]
}

// eventCounts adds up the audited events the console shows; the lock is
// held.
func (g *Registry) eventCounts() Events {
	var e Events
	for k, v := range g.events {
		if f := e.counter(k.event, k.outcome == "ok"); f != nil {
			*f += v
		}
	}
	e.Reencrypted, e.Unreadable = g.values["values"], g.values["unreadable"]
	return e
}

// counter is the field an audited event adds to, or nil.
func (e *Events) counter(event string, ok bool) *uint64 {
	if strings.HasPrefix(event, "admin.") {
		return pick(ok, &e.AdminActions, &e.AdminRefused)
	}
	switch event {
	case "auth.login":
		return pick(ok, &e.Logins, &e.LoginsRefused)
	case "auth.apikey":
		return pick(ok, nil, &e.APIKeysRefused)
	case "access.strike":
		return &e.Strikes
	case "auth.blocked":
		return &e.Blocks
	}
	return nil
}

func pick(ok bool, yes, no *uint64) *uint64 {
	if ok {
		return yes
	}
	return no
}
