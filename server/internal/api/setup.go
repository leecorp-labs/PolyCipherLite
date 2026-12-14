package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/leecorp-labs/PolyCipherLite/internal/passrule"
	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"
	"github.com/leecorp-labs/PolyCipherLite/internal/unsealx"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/audit"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/setup"
)

// First setup from the web (ARCHITECTURE D40), only with PCLITE_WEB_SETUP
// on a new instance: GET /v1/setup tells whether it is still to be done;
// POST /v1/setup/start gives a one-time key; POST /v1/setup takes the
// administrator name and, sealed for that key and bound to the name, the
// unseal and administrator passphrases. Once done, the routes refuse.

// Setup creates the instance and opens it.
type Setup interface {
	Needed() bool
	Create(ctx context.Context, unsealPass, admin, adminPass []byte, remote string) error
}

// ErrSetupOpen is returned by a Setup whose instance was created but did
// not open: it then opens through the unseal page.
var ErrSetupOpen = errors.New("api: instance created but not opened")

func (s *server) routeSetup(mux *http.ServeMux) {
	if s.opts.Setup == nil {
		return
	}
	needed := func(w http.ResponseWriter, _ *http.Request) {
		s.reply(w, http.StatusOK, map[string]bool{"needed": s.opts.Setup.Needed()})
	}
	s.routes(mux, "/v1/setup", []methodHandler{{"GET", needed}, {"POST", s.setupFinish}})
	s.route(mux, "POST", "/v1/setup/start", s.setupStart)
}

func (s *server) setupStart(w http.ResponseWriter, r *http.Request) {
	if !s.opts.Setup.Needed() {
		s.setupFail(w, r, setup.ErrDone)
		return
	}
	id, pub, err := s.setupPool.Start()
	if err != nil {
		s.fail(w, r, http.StatusServiceUnavailable, "busy")
		return
	}
	s.reply(w, http.StatusOK, startReply(id, pub))
}

type setupRequest struct {
	Admin string `json:"admin"`
	exchangeRequest
}

func (s *server) setupFinish(w http.ResponseWriter, r *http.Request) {
	var req setupRequest
	if err := decodeJSON(r.Body, &req); err != nil {
		s.fail(w, r, http.StatusBadRequest, "bad_request")
		return
	}
	err := s.setup(r, req)
	s.auditSetup(r, req.Admin, err)
	if err != nil {
		s.setupFail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusCreated)
	s.encode(w, map[string]string{"user": req.Admin})
}

// setup opens the sealed passphrases and creates the instance.
func (s *server) setup(r *http.Request, req setupRequest) error {
	if !s.opts.Setup.Needed() {
		return setup.ErrDone
	}
	m, err := req.message()
	if err != nil {
		return errSecret
	}
	priv, ok := s.setupPool.Take(m.ID)
	if !ok {
		return errSecret
	}
	plain, err := unsealx.OpenFor(priv, m, unsealx.SetupInfo, req.Admin)
	if err != nil {
		return errSecret
	}
	defer clear(plain)
	var pass struct{ Unseal, Admin string }
	if err := json.Unmarshal(plain, &pass); err != nil {
		return errSecret
	}
	unseal, admin := []byte(pass.Unseal), []byte(pass.Admin)
	defer clear(unseal)
	defer clear(admin)
	return s.opts.Setup.Create(r.Context(), unseal, []byte(req.Admin), admin, remoteIP(r))
}

func (s *server) auditSetup(r *http.Request, admin string, err error) {
	if s.opts.Audit == nil {
		return
	}
	rec := audit.Record{Event: "setup.create", User: admin, Remote: remoteIP(r), Severity: "security"}
	if err != nil {
		rec.Error = err.Error()
	}
	s.opts.Audit.Write(rec)
}

var setupErrors = []struct {
	err    error
	status int
	code   string
}{
	{setup.ErrDone, http.StatusConflict, "already_set_up"},
	{errSecret, http.StatusBadRequest, "bad_secret"},
	{passrule.ErrTooShort, http.StatusBadRequest, "weak_passphrase"},
	{passrule.ErrTooLong, http.StatusBadRequest, "weak_passphrase"},
	{serverkeys.ErrUserName, http.StatusBadRequest, "bad_user_name"},
	{setup.ErrObviousAdmin, http.StatusBadRequest, "obvious_admin"},
	{ErrSetupOpen, http.StatusInternalServerError, "setup_not_opened"},
}

func (s *server) setupFail(w http.ResponseWriter, r *http.Request, err error) {
	for _, e := range setupErrors {
		if errors.Is(err, e.err) {
			s.fail(w, r, e.status, e.code)
			return
		}
	}
	s.fail(w, r, http.StatusInternalServerError, "internal")
}
