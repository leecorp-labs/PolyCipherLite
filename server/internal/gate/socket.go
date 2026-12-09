package gate

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/internal/passrule"
	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/auth"
)

// The local channel: a Unix socket in the server's volume, mode 0600, that
// accepts only peers running as the same user as the server. One JSON line
// per connection: {"op":"unseal","passphrase":"..."}, {"op":"seal"},
// {"op":"enable","passphrase":"<new sealed passphrase>"},
// {"op":"unblock","user":"<name>"} (ARCHITECTURE D24),
// {"op":"revoke","user":"<name>"} (ARCHITECTURE D29) or {"op":"status"};
// the answer is {"ok":true,"open":bool} or
// {"ok":false,"error":"<code>"}.

const (
	maxRequest    = 4 << 10
	socketTimeout = 10 * time.Second
)

type socketRequest struct {
	Op         string `json:"op"`
	Passphrase string `json:"passphrase,omitempty"`
	User       string `json:"user,omitempty"`
}

type socketReply struct {
	OK    bool   `json:"ok"`
	Open  bool   `json:"open"`
	Error string `json:"error,omitempty"`
}

// errPeer means the peer runs as another user.
var errPeer = errors.New("gate: socket peer is not the server user")

// Listen serves the local channel at path until ctx ends. A stale socket
// file is replaced.
func (g *Gate) Listen(ctx context.Context, path string) (net.Listener, error) {
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = ln.Close()
		return nil, err
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go g.serveConn(ctx, conn)
		}
	}()
	return ln, nil
}

func (g *Gate) serveConn(ctx context.Context, conn net.Conn) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(socketTimeout))
	reply := g.handle(ctx, conn)
	_ = json.NewEncoder(conn).Encode(reply)
}

func (g *Gate) handle(ctx context.Context, conn net.Conn) socketReply {
	if err := checkPeer(conn); err != nil {
		g.audit("seal.socket", "socket", "", err)
		return socketReply{Error: "peer"}
	}
	line, err := bufio.NewReader(&limited{conn, maxRequest}).ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return socketReply{Error: "bad_request"}
	}
	var req socketRequest
	if json.Unmarshal(line, &req) != nil {
		return socketReply{Error: "bad_request"}
	}
	switch req.Op {
	case "status":
		return socketReply{OK: true, Open: g.Current() != nil}
	case "seal":
		g.Seal("socket", "")
		return socketReply{OK: true}
	case "enable":
		return g.opEnable(req.Passphrase)
	case "unseal":
		return g.opUnseal(ctx, req.Passphrase)
	case "unblock", "revoke":
		return g.opUser(req.User, userOps[req.Op])
	}
	return socketReply{Error: "bad_request"}
}

func (g *Gate) opEnable(passphrase string) socketReply {
	pass := []byte(passphrase)
	defer clear(pass)
	if len(pass) == 0 {
		return socketReply{Error: "bad_request"}
	}
	if err := g.Enable(pass, "socket", ""); err != nil {
		return socketReply{Error: Code(err)}
	}
	return socketReply{OK: true}
}

func (g *Gate) opUnseal(ctx context.Context, passphrase string) socketReply {
	pass := []byte(passphrase)
	defer clear(pass)
	if err := g.Unseal(ctx, pass, "socket", ""); err != nil {
		return socketReply{Error: Code(err)}
	}
	return socketReply{OK: true, Open: true}
}

// userOps are the user administration ops of the socket.
var userOps = map[string]func(*auth.Service, string, string) error{
	"unblock": (*auth.Service).Unblock, // ARCHITECTURE D24
	"revoke":  (*auth.Service).Revoke,  // ARCHITECTURE D29
}

// opUser runs a user administration op (unblock, revoke; audited by the
// auth service) on the open instance.
func (g *Gate) opUser(user string, op func(*auth.Service, string, string) error) socketReply {
	rt := g.Current()
	if rt == nil || rt.Auth == nil {
		return socketReply{Error: "not_open"}
	}
	if err := op(rt.Auth, user, "socket"); err != nil {
		return socketReply{Error: Code(err), Open: true}
	}
	return socketReply{OK: true, Open: true}
}

// Code is the stable name of an Unseal error, shared by the socket and the
// API.
func Code(err error) string {
	for _, c := range codes {
		if errors.Is(err, c.err) {
			return c.code
		}
	}
	return "unseal_failed"
}

// codes maps the errors of the gate and of the user operations to the
// stable names of the socket and the API.
var codes = []struct {
	err  error
	code string
}{
	{ErrAlreadyOpen, "already_open"},
	{ErrWait, "wait"},
	{ErrBadPassphrase, "bad_passphrase"},
	{ErrExchange, "bad_exchange"},
	{ErrExchangeBusy, "busy"},
	{ErrNotOpen, "not_open"},
	{passrule.ErrTooShort, "weak_passphrase"},
	{passrule.ErrTooLong, "weak_passphrase"},
	{auth.ErrNotBlocked, "not_blocked"},
	{auth.ErrNoAccessID, "no_access_id"},
	{serverkeys.ErrUserName, "bad_request"},
}

// limited stops reading after n bytes.
type limited struct {
	r net.Conn
	n int
}

func (l *limited) Read(p []byte) (int, error) {
	if l.n <= 0 {
		return 0, errors.New("gate: request too large")
	}
	if len(p) > l.n {
		p = p[:l.n]
	}
	n, err := l.r.Read(p)
	l.n -= n
	return n, err
}
