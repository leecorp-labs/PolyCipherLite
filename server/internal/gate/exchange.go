package gate

import (
	"context"
	"errors"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/internal/unsealx"
)

// Remote unseal (stage 10b). StartExchange hands out a one-time X25519 key;
// UnsealExchange opens the passphrase sent for it (unsealx) and unseals.
// A session is consumed by its first use and expires after exchangeTTL.
const (
	exchangeTTL = 60 * time.Second
	maxPending  = 16
)

// Errors of the exchange.
var (
	ErrExchangeBusy = errors.New("gate: too many unseal exchanges pending")
	ErrExchange     = errors.New("gate: unknown, expired or invalid unseal exchange")
)

// StartExchange returns a session id and the server public key for it.
func (g *Gate) StartExchange() (id string, pub []byte, err error) {
	if g.Current() != nil {
		return "", nil, ErrAlreadyOpen
	}
	id, pub, err = g.pool.Start()
	if errors.Is(err, unsealx.ErrPoolFull) {
		return "", nil, ErrExchangeBusy
	}
	return id, pub, err
}

// UnsealExchange consumes the session of m, opens the passphrase and
// unseals.
func (g *Gate) UnsealExchange(ctx context.Context, m unsealx.Message, remote string) error {
	priv, ok := g.pool.Take(m.ID)
	if !ok {
		g.audit("seal.exchange", "web", remote, ErrExchange)
		return ErrExchange
	}
	pass, err := unsealx.Open(priv, m)
	if err != nil {
		g.audit("seal.exchange", "web", remote, err)
		return ErrExchange
	}
	defer clear(pass)
	return g.Unseal(ctx, pass, "web", remote)
}
