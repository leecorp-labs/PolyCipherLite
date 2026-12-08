package auth

import (
	"errors"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/internal/unsealx"
)

// Login exchange (stage 10d): the client gets a one-time X25519 key from
// StartLogin and sends its passphrase sealed for it (unsealx, use
// LoginInfo, bound to the user name), so the passphrase never travels in
// clear inside TLS and a message made for one user or one use opens for no
// other.
const (
	exchangeTTL      = 60 * time.Second
	maxPendingLogins = 256
)

// ErrExchange means the login exchange is unknown, expired, already used, or
// was not sealed for this user.
var ErrExchange = errors.New("auth: unknown, expired or invalid login exchange")

// StartLogin returns a login exchange id and the server public key for it.
func (s *Service) StartLogin(remote string) (id string, pub []byte, err error) {
	if err := s.limit.start(remote, s.cfg.Now()); err != nil {
		s.audit("auth.login_start", "", remote, err)
		return "", nil, err
	}
	id, pub, err = s.pool.Start()
	if errors.Is(err, unsealx.ErrPoolFull) {
		s.audit("auth.login_start", "", remote, err)
		return "", nil, ErrBusy
	}
	return id, pub, err
}

// LoginExchange consumes the exchange of m, opens the passphrase of user and
// logs in as Login does.
func (s *Service) LoginExchange(user string, m unsealx.Message, remote string) (string, *Session, error) {
	priv, ok := s.pool.Take(m.ID)
	if !ok {
		s.audit("auth.login", user, remote, ErrExchange)
		return "", nil, ErrExchange
	}
	pass, err := unsealx.OpenFor(priv, m, unsealx.LoginInfo, user)
	if err != nil {
		s.audit("auth.login", user, remote, ErrExchange)
		return "", nil, ErrExchange
	}
	defer clear(pass)
	return s.Login(user, pass, remote)
}
