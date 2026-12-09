package cli

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/internal/passrule"
	"github.com/leecorp-labs/PolyCipherLite/internal/unsealx"
)

// unsealCmd and sealCmd talk to the local unseal socket of pclited (stage
// 10): the passphrase never leaves the host, and the server accepts only a
// peer running as its own user.
func unsealCmd(ctx context.Context, o *opts) error {
	if o.socket == "" && o.server == "" {
		return usageError{o.env.Msg.T("err.missing_option", "socket")}
	}
	pass, err := o.passphrase(o.env.Msg.T("prompt.unseal_passphrase"))
	if err != nil {
		return err
	}
	target := o.socket
	if o.server != "" {
		target = o.server
		err = o.remoteUnseal(ctx, pass)
	} else {
		err = askSocket(o.socket, map[string]string{"op": "unseal", "passphrase": string(pass)})
	}
	clear(pass)
	o.audit.op("unseal", target, err)
	if err != nil {
		return err
	}
	o.say("ok.unsealed")
	return nil
}

// sealCmd closes the instance; with --enable it first makes the seal
// permanent under a new sealed passphrase (typed twice): from then on only
// that passphrase, typed at the gate, opens the instance.
func sealCmd(_ context.Context, o *opts) error {
	if err := o.require("socket", o.socket); err != nil {
		return err
	}
	if !o.enable {
		err := askSocket(o.socket, map[string]string{"op": "seal"})
		o.audit.op("seal", o.socket, err)
		if err != nil {
			return err
		}
		o.say("ok.sealed")
		return nil
	}
	pass, err := o.newPassphrase(passrule.MinServer)
	if err != nil {
		return err
	}
	err = askSocket(o.socket, map[string]string{"op": "enable", "passphrase": string(pass)})
	clear(pass)
	o.audit.op("seal.enable", o.socket, err)
	if err != nil {
		return err
	}
	o.say("ok.seal_enabled")
	return nil
}

// socketError is a refusal answered by the server over the socket.
type socketError struct{ code string }

func (e *socketError) Error() string { return "unseal socket: " + e.code }

type socketReply struct {
	OK    bool   `json:"ok"`
	Open  bool   `json:"open"`
	Error string `json:"error"`
}

func askSocket(path string, req any) error {
	conn, err := net.DialTimeout("unix", path, 5*time.Second)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	line, err := json.Marshal(req)
	if err != nil {
		return err
	}
	if _, err := conn.Write(append(line, '\n')); err != nil {
		return err
	}
	var reply socketReply
	if err := json.NewDecoder(bufio.NewReader(conn)).Decode(&reply); err != nil {
		return err
	}
	if !reply.OK {
		return &socketError{code: reply.Error}
	}
	return nil
}

// socketMessage translates the socket refusal codes.
func socketMessage(err error) (string, bool) {
	var se *socketError
	if !errors.As(err, &se) {
		return "", false
	}
	return "err.unseal." + se.code, true
}

// remoteUnseal opens a sealed server over HTTPS with the one-time exchange
// of unsealx, so the passphrase is not readable inside a TLS-terminating
// proxy.
func (o *opts) remoteUnseal(ctx context.Context, pass []byte) error {
	client, err := o.httpClient()
	if err != nil {
		return err
	}
	api := &apiClient{client: client, base: strings.TrimRight(o.server, "/"), lang: o.env.Msg.T("lang.tag")}
	body, err := api.sealedPassphrase(ctx, "/v1/unseal/start", unsealx.Info, "", pass)
	if err != nil {
		return err
	}
	return api.call(ctx, "/v1/unseal", body, nil)
}

// sealedPassphrase starts an exchange at startPath and returns the request
// body carrying pass sealed for it (use info, bound to bind).
func (a *apiClient) sealedPassphrase(ctx context.Context, startPath, info, bind string, pass []byte) (map[string]string, error) {
	var start struct {
		ID        string `json:"id"`
		PublicKey string `json:"public_key"`
	}
	if err := a.call(ctx, startPath, nil, &start); err != nil {
		return nil, err
	}
	serverPub, err := base64.StdEncoding.DecodeString(start.PublicKey)
	if err != nil {
		return nil, err
	}
	m, err := unsealx.SealFor(serverPub, start.ID, info, bind, pass)
	if err != nil {
		return nil, err
	}
	b64 := base64.StdEncoding.EncodeToString
	return map[string]string{"id": m.ID, "public_key": b64(m.PublicKey), "nonce": b64(m.Nonce), "ciphertext": b64(m.Ciphertext)}, nil
}

// userUnblock lifts the block of a user (ARCHITECTURE D24) through the local
// socket; pclited audits it.
func userUnblock(_ context.Context, o *opts) error { return o.userOp("unblock", "ok.unblocked") }

// userRevoke revokes the access id of a user (ARCHITECTURE D29): the server
// ends the user's sessions and refuses the login from then on.
func userRevoke(_ context.Context, o *opts) error { return o.userOp("revoke", "ok.revoked") }

func (o *opts) userOp(op, okKey string) error {
	if err := o.require("socket", o.socket, "name", o.name); err != nil {
		return err
	}
	err := askSocket(o.socket, map[string]string{"op": op, "user": o.name})
	o.audit.op("user."+op, o.name, err)
	if err != nil {
		return err
	}
	o.say(okKey, o.name)
	return nil
}
