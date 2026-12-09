// Package gate holds the sealed or open state of the pclited instance
// (ROADMAP stage 10). Unseal opens the instance with a passphrase given at
// run time; Seal closes it and wipes its keys. Failures impose a growing
// delay, and every attempt is audited.
package gate

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/internal/passrule"
	"github.com/leecorp-labs/PolyCipherLite/internal/unsealx"
	"github.com/leecorp-labs/PolyCipherLite/keyring"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/audit"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/state"
)

// Errors returned by Unseal.
var (
	ErrAlreadyOpen   = errors.New("gate: instance already open")
	ErrWait          = errors.New("gate: too many failures; wait before trying again")
	ErrBadPassphrase = errors.New("gate: wrong passphrase")
	ErrNotOpen       = errors.New("gate: instance not open")
)

// maxDelay caps the delay imposed after repeated failures.
const maxDelay = 5 * time.Minute

// Opener opens the instance with passphrase and returns its runtime.
type Opener func(ctx context.Context, passphrase []byte) (*state.Runtime, error)

// Gate is safe for concurrent use.
type Gate struct {
	open Opener
	log  *audit.Log
	now  func() time.Time

	mu       sync.Mutex // serializes Unseal and Seal
	cur      atomic.Pointer[state.Runtime]
	failures int
	until    time.Time

	pool *unsealx.Pool // pending remote unseal exchanges
}

// New returns a sealed gate. now may be nil (time.Now).
func New(open Opener, log *audit.Log, now func() time.Time) *Gate {
	if now == nil {
		now = time.Now
	}
	return &Gate{open: open, log: log, now: now, pool: unsealx.NewPool(exchangeTTL, maxPending, now)}
}

// Current returns the open runtime, or nil while sealed.
func (g *Gate) Current() *state.Runtime { return g.cur.Load() }

// Unseal opens the instance with passphrase. channel ("socket", "web",
// "file") and remote go to the audit log.
func (g *Gate) Unseal(ctx context.Context, passphrase []byte, channel, remote string) (err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	defer func() { g.audit("seal.unseal", channel, remote, err) }()
	if g.cur.Load() != nil {
		return ErrAlreadyOpen
	}
	if g.now().Before(g.until) {
		return ErrWait
	}
	rt, err := g.open(ctx, passphrase)
	if err != nil {
		g.failures++
		g.until = g.now().Add(min(time.Second<<min(g.failures-1, 9), maxDelay))
		if errors.Is(err, keyring.ErrWrongKey) {
			return ErrBadPassphrase
		}
		return err
	}
	g.failures, g.until = 0, time.Time{}
	g.cur.Store(rt)
	return nil
}

// Seal closes the open instance, ending sessions and wiping keys. It
// reports whether the instance was open.
func (g *Gate) Seal(channel, remote string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	rt := g.cur.Swap(nil)
	if rt == nil {
		return false
	}
	if rt.Close != nil {
		rt.Close()
	}
	g.audit("seal.seal", channel, remote, nil)
	return true
}

// Enable enables the seal for good with passphrase (the new sealed
// passphrase), then closes the instance: from now on only that passphrase,
// typed at the gate, opens it. The instance must be open.
func (g *Gate) Enable(passphrase []byte, channel, remote string) (err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	defer func() { g.audit("seal.enable", channel, remote, err) }()
	rt := g.cur.Load()
	if rt == nil {
		return ErrNotOpen
	}
	if err := passrule.Check(passphrase, passrule.MinServer); err != nil {
		return err // whoever talks to the socket directly gets the same rule as pclite
	}
	if rt.Enable == nil {
		return errors.New("gate: enabling the seal is not supported")
	}
	if err := rt.Enable(passphrase); err != nil {
		return err
	}
	g.cur.Store(nil)
	if rt.Close != nil {
		rt.Close()
	}
	return nil
}

func (g *Gate) audit(event, channel, remote string, err error) {
	if g.log == nil {
		return
	}
	r := audit.Record{Event: event, Remote: remote, Detail: channel}
	if err != nil {
		r.Error = err.Error()
	}
	g.log.Write(r)
}
