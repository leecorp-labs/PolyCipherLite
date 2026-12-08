package api

import (
	"encoding/base64"
	"errors"
	"net/http"

	"github.com/leecorp-labs/PolyCipherLite/internal/unsealx"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/gate"
)

// Remote unseal routes (stage 10b), registered only in sealed mode. The
// passphrase itself is the authentication; the gate limits attempts.
func (s *server) routeUnseal(mux *http.ServeMux) {
	s.route(mux, "POST", "/v1/unseal/start", s.unsealStart)
	s.route(mux, "POST", "/v1/unseal", s.unsealFinish)
}

func (s *server) unsealStart(w http.ResponseWriter, r *http.Request) {
	id, pub, err := s.opts.Gate.StartExchange()
	if err != nil {
		s.unsealFail(w, r, err)
		return
	}
	s.reply(w, http.StatusOK, startReply(id, pub))
}

func startReply(id string, pub []byte) map[string]string {
	return map[string]string{"id": id, "public_key": base64.StdEncoding.EncodeToString(pub)}
}

// exchangeRequest is a passphrase sealed for an exchange (unsealx.Message),
// in base64, shared by unseal and login.
type exchangeRequest struct {
	ID         string `json:"id"`
	PublicKey  string `json:"public_key"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

func (e exchangeRequest) message() (unsealx.Message, error) {
	pub, e1 := base64.StdEncoding.DecodeString(e.PublicKey)
	nonce, e2 := base64.StdEncoding.DecodeString(e.Nonce)
	ct, e3 := base64.StdEncoding.DecodeString(e.Ciphertext)
	if err := errors.Join(e1, e2, e3); err != nil || e.ID == "" {
		return unsealx.Message{}, errBadRequest
	}
	return unsealx.Message{ID: e.ID, PublicKey: pub, Nonce: nonce, Ciphertext: ct}, nil
}

func (s *server) unsealFinish(w http.ResponseWriter, r *http.Request) {
	var req exchangeRequest
	err := decodeJSON(r.Body, &req)
	m, merr := req.message()
	if err != nil || merr != nil {
		s.fail(w, r, http.StatusBadRequest, "bad_request")
		return
	}
	if err := s.opts.Gate.UnsealExchange(r.Context(), m, remoteIP(r)); err != nil {
		s.unsealFail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// unsealStatus maps gate errors to HTTP statuses (codes from gate.Code).
var unsealStatus = map[string]int{
	"already_open":   http.StatusConflict,
	"wait":           http.StatusTooManyRequests,
	"bad_passphrase": http.StatusUnauthorized,
	"bad_exchange":   http.StatusBadRequest,
	"busy":           http.StatusServiceUnavailable,
	"unseal_failed":  http.StatusInternalServerError,
}

func (s *server) unsealFail(w http.ResponseWriter, r *http.Request, err error) {
	code := gate.Code(err)
	s.fail(w, r, unsealStatus[code], code)
}
