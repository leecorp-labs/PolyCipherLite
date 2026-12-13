package api

import (
	"net/http"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/state"
)

// Settings of the instance (ARCHITECTURE D41), for administrators:
//
//   - GET /v1/settings answers the tuning of the writes in force, whether
//     an administrator saved it (else it comes from PCLITE_WAL_* and
//     PCLITE_WRITE_QUEUE), and how the WAL of each database keeps up;
//   - PUT /v1/settings checks, saves and applies a new tuning at once.
//
// Both are audited, refusals too.

func (s *server) routeSettings(mux *http.ServeMux) {
	s.routes(mux, "/v1/settings", []methodHandler{{"GET", s.open(s.getSettings)}, {"PUT", s.open(s.putSettings)}})
}

type settingsReply struct {
	Writes state.Tuning    `json:"writes"`
	Saved  bool            `json:"saved"`
	WAL    []state.WALStat `json:"wal"`
}

func (s *server) getSettings(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	sess, ok := s.adminSession(w, r, rt, "settings.read")
	if !ok {
		return
	}
	if rt.Tuning == nil {
		s.record(r, sess, access{event: "admin.settings.read", err: errNotSupported})
		s.adminFail(w, r, errNotSupported)
		return
	}
	t, saved := rt.Tuning.Tuning()
	s.record(r, sess, access{event: "admin.settings.read"})
	s.reply(w, http.StatusOK, settingsReply{Writes: t, Saved: saved, WAL: rt.Tuning.WALStats()})
}

func (s *server) putSettings(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	sess, ok := s.adminSession(w, r, rt, "settings.change")
	if !ok {
		return
	}
	var req struct {
		Writes state.Tuning `json:"writes"`
	}
	err := decodeJSON(r.Body, &req)
	switch {
	case err != nil:
		s.record(r, sess, access{event: "admin.settings.change", err: err})
		s.fail(w, r, http.StatusBadRequest, "bad_request")
		return
	case rt.Tuning == nil:
		err = errNotSupported
	default:
		err = rt.Tuning.SetTuning(r.Context(), req.Writes, sess.User)
	}
	s.record(r, sess, access{event: "admin.settings.change", err: err})
	if err != nil {
		s.adminFail(w, r, err)
		return
	}
	t, saved := rt.Tuning.Tuning()
	s.reply(w, http.StatusOK, settingsReply{Writes: t, Saved: saved, WAL: rt.Tuning.WALStats()})
}
