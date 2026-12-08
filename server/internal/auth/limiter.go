package auth

import (
	"sync"
	"time"
)

// Limits of login attempts. They are checked before Argon2id runs, so a
// flood of attempts cannot make the server burn memory and CPU.
const (
	maxFailuresPerUser = 5
	userWindow         = 15 * time.Minute
	maxAttemptsPerIP   = 20
	ipWindow           = time.Minute
	maxConcurrentKDF   = 4
	maxStartsPerIP     = 20 // login exchanges started per address per ipWindow
)

// window counts events inside a sliding time window.
type window struct {
	events []time.Time
}

func (w *window) count(now time.Time, span time.Duration) int {
	cut := 0
	for cut < len(w.events) && now.Sub(w.events[cut]) >= span {
		cut++
	}
	w.events = w.events[cut:]
	return len(w.events)
}

// limiter tracks failures per user, attempts per address, and how many
// key derivations run at once.
type limiter struct {
	mu       sync.Mutex
	failures map[string]*window // per user
	attempts map[string]*window // per address
	starts   map[string]*window // login exchanges started, per address
	kdf      chan struct{}
}

func newLimiter() *limiter {
	return &limiter{
		failures: map[string]*window{},
		attempts: map[string]*window{},
		starts:   map[string]*window{},
		kdf:      make(chan struct{}, maxConcurrentKDF),
	}
}

func get(m map[string]*window, key string) *window {
	w := m[key]
	if w == nil {
		w = &window{}
		m[key] = w
	}
	return w
}

// admit records an attempt from addr and reports which limit, if any, stops
// it: ErrRateLimited (address) or ErrLocked (user).
func (l *limiter) admit(user, addr string, now time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	a := get(l.attempts, addr)
	if a.count(now, ipWindow) >= maxAttemptsPerIP {
		return ErrRateLimited
	}
	a.events = append(a.events, now)
	if get(l.failures, user).count(now, userWindow) >= maxFailuresPerUser {
		return ErrLocked
	}
	return nil
}

// start records a login exchange started from addr, or refuses it with
// ErrRateLimited, so one address cannot fill the pool of pending exchanges.
func (l *limiter) start(addr string, now time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	w := get(l.starts, addr)
	if w.count(now, ipWindow) >= maxStartsPerIP {
		return ErrRateLimited
	}
	w.events = append(w.events, now)
	return nil
}

// fail records a failed login of user; success clears its failures.
func (l *limiter) fail(user string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	w := get(l.failures, user)
	w.events = append(w.events, now)
}

func (l *limiter) succeed(user string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.failures, user)
}

// acquire takes a key-derivation slot without waiting; release returns it.
func (l *limiter) acquire() bool {
	select {
	case l.kdf <- struct{}{}:
		return true
	default:
		return false
	}
}

func (l *limiter) release() { <-l.kdf }
