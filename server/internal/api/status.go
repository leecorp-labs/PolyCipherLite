package api

import (
	"net/http"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/metrics"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/state"
)

// GET /v1/status (ARCHITECTURE D49), for administrators: what the instance
// costs and how it is used, for the Monitoring tab of the web console. The
// same counters as the Prometheus metrics, which need no listener for this:
// CPU time, memory, open files, disk space, requests and latency by route
// pattern, logins and refusals, strikes, sessions, and the size and WAL of
// each database. Counts and times only. Audited.

type statusReply struct {
	metrics.Snapshot
	Sessions  int             `json:"sessions"`
	Databases []state.WALStat `json:"databases"`
	Disk      metrics.Disk    `json:"disk"`
}

func (s *server) routeStatus(mux *http.ServeMux) {
	s.route(mux, "GET", "/v1/status", s.open(s.status))
}

func (s *server) status(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	sess, ok := s.adminSession(w, r, rt, "status")
	if !ok {
		return
	}
	if s.opts.Metrics == nil {
		s.adminFail(w, r, errNotSupported)
		return
	}
	out := statusReply{Snapshot: s.opts.Metrics.Snapshot(), Databases: []state.WALStat{}}
	if rt.Auth != nil {
		out.Sessions = rt.Auth.Sessions()
	}
	if rt.Tuning != nil {
		out.Databases = rt.Tuning.WALStats()
	}
	if s.opts.DataDir != "" {
		out.Disk = metrics.ReadDisk(s.opts.DataDir)
	}
	s.record(r, sess, access{event: "admin.status"})
	s.reply(w, http.StatusOK, out)
}
