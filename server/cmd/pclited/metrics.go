package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/audit"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/gate"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/metrics"
)

// Metrics (ARCHITECTURE D49): off unless PCLITE_METRICS_ADDR is set. They
// are served with the API's TLS on a listener of their own, never on the
// API port, so a firewall or the Compose file decides who reaches them.

// metricsServer is the metrics listener and what it reads.
type metricsServer struct {
	addr  string
	pprof bool
	reg   *metrics.Registry
	gate  *gate.Gate
	tls   *tls.Config
	log   *audit.Log
}

// start serves the metrics until ctx ends; with no address it does nothing.
func (m metricsServer) start(ctx context.Context) {
	addr, log := m.addr, m.log
	if addr == "" || m.reg == nil {
		return
	}
	srv := &http.Server{Addr: addr, Handler: m.reg.Handler(gauges(m.gate), m.pprof), TLSConfig: m.tls,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
	go func() {
		err := srv.ListenAndServeTLS("", "")
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Write(audit.Record{Event: "metrics.stop", Error: err.Error()})
			_, _ = fmt.Fprintln(os.Stderr, "metrics:", err)
		}
	}()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	log.Write(audit.Record{Event: "metrics.start", Detail: addr})
}

// gauges reads, at each scrape, the seal, the sessions and the WAL of each
// database.
func gauges(g *gate.Gate) func() []metrics.Sample {
	return func() []metrics.Sample {
		rt := g.Current()
		sealed := 1.0
		if rt != nil {
			sealed = 0
		}
		out := []metrics.Sample{{Name: "pclite_sealed", Help: "1 while the instance is sealed (closed), 0 when open.", Type: "gauge", Value: sealed}}
		if rt == nil {
			return out
		}
		if rt.Auth != nil {
			out = append(out, metrics.Sample{Name: "pclite_sessions", Help: "Live sessions, API keys included.", Type: "gauge", Value: float64(rt.Auth.Sessions())})
		}
		if rt.Tuning != nil {
			for _, w := range rt.Tuning.WALStats() {
				db := map[string]string{"database": w.Database}
				out = append(out,
					metrics.Sample{Name: "pclite_wal_bytes", Help: "Size of the WAL of each database.", Type: "gauge", Labels: db, Value: float64(w.WALBytes)},
					metrics.Sample{Name: "pclite_wal_lag_frames", Help: "WAL frames not yet copied into each database.", Type: "gauge", Labels: db, Value: float64(w.LagFrames)},
					metrics.Sample{Name: "pclite_wal_checkpoints_total", Help: "Background checkpoints of each database.", Type: "counter", Labels: db, Value: float64(w.Checkpoints)},
					metrics.Sample{Name: "pclite_wal_truncates_total", Help: "WAL truncations of each database (soft limit).", Type: "counter", Labels: db, Value: float64(w.Truncates)},
					metrics.Sample{Name: "pclite_wal_forced_total", Help: "WAL truncations that paused writers (hard limit).", Type: "counter", Labels: db, Value: float64(w.Forced)})
			}
		}
		return out
	}
}
