package api

import (
	"net/http"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/state"
)

// Settings of the instance (ARCHITECTURE D41, D42), for administrators:
//
//   - GET /v1/settings answers the settings in force by group (writes,
//     rotation, access), the groups an administrator saved (the others come
//     from the environment), and how the WAL of each database keeps up;
//   - PUT /v1/settings checks, saves and applies the groups it carries, at
//     once; a group left out is kept;
//   - POST /v1/seal seals the instance now (emergency): every session ends,
//     the databases close, and only the unseal passphrase opens it again.
//
// All are audited, refusals too.

func (s *server) routeSettings(mux *http.ServeMux) {
	s.routes(mux, "/v1/settings", []methodHandler{{"GET", s.open(s.getSettings)}, {"PUT", s.open(s.putSettings)}})
	s.route(mux, "POST", "/v1/seal", s.open(s.sealNow))
}

type settingsReply struct {
	state.Settings
	Saved []string        `json:"saved"`
	WAL   []state.WALStat `json:"wal"`
}

func settingsOf(t state.Tuner) settingsReply {
	cur, saved := t.Settings()
	return settingsReply{Settings: cur, Saved: saved, WAL: t.WALStats()}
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
	s.record(r, sess, access{event: "admin.settings.read"})
	s.reply(w, http.StatusOK, settingsOf(rt.Tuning))
}

func (s *server) putSettings(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	sess, ok := s.adminSession(w, r, rt, "settings.change")
	if !ok {
		return
	}
	var req state.SettingsChange
	err := decodeJSON(r.Body, &req)
	switch {
	case err != nil:
		s.record(r, sess, access{event: "admin.settings.change", err: err})
		s.fail(w, r, http.StatusBadRequest, "bad_request")
		return
	case rt.Tuning == nil:
		err = errNotSupported
	default:
		err = rt.Tuning.SetSettings(r.Context(), req, sess.User)
	}
	s.record(r, sess, access{event: "admin.settings.change", detail: changedGroups(req), err: err})
	if err != nil {
		s.adminFail(w, r, err)
		return
	}
	s.reply(w, http.StatusOK, settingsOf(rt.Tuning))
}

func changedGroups(ch state.SettingsChange) string {
	out := ""
	for _, g := range []struct {
		set  bool
		name string
	}{{ch.Writes != nil, "writes"}, {ch.Rotation != nil, "rotation"}, {ch.Access != nil, "access"}} {
		if g.set {
			if out != "" {
				out += ","
			}
			out += g.name
		}
	}
	return out
}

// sealNow seals the instance at an administrator's request (D42).
func (s *server) sealNow(w http.ResponseWriter, r *http.Request, rt *state.Runtime) {
	sess, ok := s.adminSession(w, r, rt, "seal")
	if !ok {
		return
	}
	if s.opts.Gate == nil {
		s.record(r, sess, access{event: "admin.seal", err: errNotSupported})
		s.adminFail(w, r, errNotSupported)
		return
	}
	s.record(r, sess, access{event: "admin.seal"})
	s.opts.Gate.Seal("api:"+sess.User, remoteIP(r))
	s.reply(w, http.StatusOK, map[string]bool{"sealed": true})
}

// loginPlaintext tells whether the passphrase itself is accepted now.
func (s *server) loginPlaintext(rt *state.Runtime) bool {
	if rt != nil && rt.LoginPlaintext != nil {
		return rt.LoginPlaintext()
	}
	return s.opts.LoginPlaintext
}
