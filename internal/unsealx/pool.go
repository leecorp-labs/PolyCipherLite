package unsealx

import (
	"crypto/ecdh"
	"errors"
	"sync"
	"time"
)

// ErrPoolFull means too many sessions are pending.
var ErrPoolFull = errors.New("unsealx: too many exchanges pending")

// Pool holds the pending server sessions of an exchange: each is handed out
// by Start, consumed by its first Take, and expires after its TTL. It is
// safe for concurrent use.
type Pool struct {
	ttl time.Duration
	max int
	now func() time.Time

	mu      sync.Mutex
	pending map[string]poolEntry
}

type poolEntry struct {
	priv    *ecdh.PrivateKey
	expires time.Time
}

// NewPool returns a pool of at most max sessions living ttl each. now may
// be nil (time.Now).
func NewPool(ttl time.Duration, maxPending int, now func() time.Time) *Pool {
	if now == nil {
		now = time.Now
	}
	return &Pool{ttl: ttl, max: maxPending, now: now, pending: map[string]poolEntry{}}
}

// Start creates a session and returns its id and server public key.
func (p *Pool) Start() (id string, pub []byte, err error) {
	id, priv, err := NewSession()
	if err != nil {
		return "", nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	for k, e := range p.pending {
		if now.After(e.expires) {
			delete(p.pending, k)
		}
	}
	if len(p.pending) >= p.max {
		return "", nil, ErrPoolFull
	}
	p.pending[id] = poolEntry{priv: priv, expires: now.Add(p.ttl)}
	return id, priv.PublicKey().Bytes(), nil
}

// Take consumes the session id (even when the caller then fails) and returns
// its private key, or false when it is unknown or expired.
func (p *Pool) Take(id string) (*ecdh.PrivateKey, bool) {
	p.mu.Lock()
	e, ok := p.pending[id]
	delete(p.pending, id)
	p.mu.Unlock()
	if !ok || p.now().After(e.expires) {
		return nil, false
	}
	return e.priv, true
}
