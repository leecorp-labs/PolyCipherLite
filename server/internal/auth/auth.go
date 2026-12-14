// Package auth logs users in: the user's passphrase, combined with the
// instance pepper, opens the user's keyring, whose private key opens the
// user's envelope of table keys (ARCHITECTURE D37), which becomes a session
// held only in memory. Limits run before the expensive key derivation, unknown
// users cost the same work and get the same answer as wrong passphrases,
// and every attempt is audited.
package auth

import (
	"crypto/rand"
	"errors"
	"os"
	"sync"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"
	"github.com/leecorp-labs/PolyCipherLite/internal/unsealx"
	"github.com/leecorp-labs/PolyCipherLite/keyring"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/audit"
)

// Errors returned by Login. ErrBadLogin covers unknown users and wrong
// passphrases alike, so callers cannot tell which.
var (
	ErrBadLogin    = errors.New("auth: invalid user or passphrase")
	ErrLocked      = errors.New("auth: too many failures for this user; try later")
	ErrRateLimited = errors.New("auth: too many attempts from this address; try later")
	ErrBusy        = errors.New("auth: too many logins in progress; try later")
)

// Config configures the service.
type Config struct {
	UsersDir string // directory of <user>.keyring files
	Pepper   []byte // instance pepper (copied)
	// GrantsKey authenticates the <user>.grants files (copied). A missing
	// file means no table role; an altered one refuses the login.
	GrantsKey []byte
	TTL       time.Duration // idle session lifetime
	Audit     *audit.Log
	Now       func() time.Time // clock, for tests; nil means time.Now
	// StrikeLimit improper accesses inside StrikeWindow block the user
	// (ARCHITECTURE D24); 0 only audits the strikes. StrikeWindow 0 means 15 minutes.
	StrikeLimit  int
	StrikeWindow time.Duration
	// Cost is the Argon2id cost of the decoy keyring used for unknown users;
	// it must match the cost of real user keyrings (default: the keyring
	// default, which pclite user add uses).
	Cost *keyring.Argon2Params
	// Roles returns the roles (groups) of the instance (ARCHITECTURE D45);
	// a session gets its own grants plus those of its roles. Nil: no roles.
	Roles func() map[string]serverkeys.Role
	// Keys is the server keyring: a user made before D37 gets, at its first
	// login, an envelope with the keys of the tables it may decrypt from
	// here (nil: from the keys its old keyring held).
	Keys *keyring.Keyring
}

// Service is safe for concurrent use.
type Service struct {
	cfg      Config
	limit    *limiter
	sessions *sessions
	pool     *unsealx.Pool // pending login exchanges (stage 10d)
	decoy    []byte        // a sealed keyring nobody can open, for unknown users
	strikes  strikes
	blocked  map[string]bool // guarded by strikes.mu
	// access is held for reading from the moment a login reads the grants
	// until its session exists, and for writing while grants or keys change
	// (ChangeAccess), so a session never misses a change.
	access sync.RWMutex
}

// New prepares the service.
func New(cfg Config) (*Service, error) {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.StrikeWindow <= 0 {
		cfg.StrikeWindow = 15 * time.Minute
	}
	cfg.Pepper = append([]byte(nil), cfg.Pepper...)
	cfg.GrantsKey = append([]byte(nil), cfg.GrantsKey...)
	cost := keyring.DefaultArgon2Params
	if cfg.Cost != nil {
		cost = *cfg.Cost
	}
	decoy, err := newDecoy(cfg.Pepper, cost)
	if err != nil {
		return nil, err
	}
	return &Service{cfg: cfg, limit: newLimiter(), sessions: newSessions(cfg.TTL),
		pool: unsealx.NewPool(exchangeTTL, maxPendingLogins, cfg.Now), decoy: decoy,
		strikes: strikes{users: map[string]*window{}}, blocked: map[string]bool{}}, nil
}

// newDecoy seals an empty keyring under a random passphrase and the pepper,
// with the cost of real user keyrings, so that opening it costs the same.
func newDecoy(pepper []byte, cost keyring.Argon2Params) ([]byte, error) {
	pass := make([]byte, 32)
	if _, err := rand.Read(pass); err != nil {
		return nil, err
	}
	defer clear(pass)
	return keyring.New(keyring.WithPepper(pepper), keyring.WithArgon2Params(cost)).SealWithPassphrase(pass)
}

// Login checks the limits, opens the user's keyring and starts a session.
func (s *Service) Login(user string, passphrase []byte, remote string) (token string, sess *Session, err error) {
	now := s.cfg.Now()
	defer func() { s.audit("auth.login", user, remote, err) }()
	if err := s.limit.admit(user, remote, now); err != nil {
		return "", nil, err
	}
	if !s.limit.acquire() {
		return "", nil, ErrBusy
	}
	defer s.limit.release()
	r, err := s.open(user, passphrase)
	if err != nil {
		s.limit.fail(user, now)
		return "", nil, ErrBadLogin
	}
	s.access.RLock()
	defer s.access.RUnlock()
	grants, err := s.grants(user)
	if err != nil {
		r.Wipe()
		s.limit.fail(user, now)
		s.audit("auth.grants", user, remote, err) // altered grants: a security event of its own
		return "", nil, ErrBadLogin
	}
	s.limit.succeed(user)
	if grants.ID != "" && s.revoked(grants.ID) { // told only to whoever knows the passphrase
		r.Wipe()
		return "", nil, ErrRevoked
	}
	if s.isBlocked(user) {
		r.Wipe()
		return "", nil, ErrBlocked
	}
	keys, err := s.sessionKeys(user, r, passphrase, &grants, remote)
	if err != nil {
		s.audit("auth.envelope", user, remote, err) // altered envelope: a security event of its own
		return "", nil, ErrBadLogin
	}
	return s.sessions.add(user, keys, s.Effective(grants), now)
}

// Effective returns g with the grants of its roles added (D45).
func (s *Service) Effective(g serverkeys.Grants) serverkeys.Grants {
	if s.cfg.Roles == nil {
		return g
	}
	return g.WithRoles(s.cfg.Roles())
}

// grants reads the user's grants file; no file means no table role.
func (s *Service) grants(user string) (serverkeys.Grants, error) {
	path, err := serverkeys.GrantsFile(s.cfg.UsersDir, user)
	if err != nil {
		return serverkeys.Grants{}, err
	}
	data, err := os.ReadFile(path) // #nosec G304 -- name validated by serverkeys.GrantsFile
	if errors.Is(err, os.ErrNotExist) {
		return serverkeys.Grants{User: user}, nil
	}
	if err != nil {
		return serverkeys.Grants{}, err
	}
	return serverkeys.OpenGrants(s.cfg.GrantsKey, user, data)
}

// open reads and opens the user's keyring; a missing or invalid user opens
// the decoy instead, which always fails after the same work.
func (s *Service) open(user string, passphrase []byte) (*keyring.Keyring, error) {
	sealed := s.decoy
	if path, err := serverkeys.UserFile(s.cfg.UsersDir, user); err == nil {
		if b, err := os.ReadFile(path); err == nil { // #nosec G304 -- name validated by serverkeys.UserFile
			sealed = b
		}
	}
	return keyring.OpenWithPassphrase(sealed, passphrase, keyring.WithPepper(s.cfg.Pepper))
}

// Sessions counts the live sessions, API keys included (metrics, D49).
func (s *Service) Sessions() int {
	s.sessions.mu.Lock()
	defer s.sessions.mu.Unlock()
	return len(s.sessions.byID)
}

// Session returns the live session of token.
func (s *Service) Session(token string) (*Session, bool) { return s.sessions.get(token, s.cfg.Now()) }

// Logout ends the session of token and wipes its keys.
func (s *Service) Logout(token, remote string) bool {
	sess, ok := s.sessions.remove(token)
	if ok {
		s.audit("auth.logout", sess.User, remote, nil)
	}
	return ok
}

// Sweep ends expired sessions; call it periodically.
func (s *Service) Sweep() {
	for _, sess := range s.sessions.sweep(s.cfg.Now()) {
		s.audit("auth.expired", sess.User, "", nil)
	}
}

// Close ends every session.
func (s *Service) Close() {
	s.sessions.closeAll()
	clear(s.cfg.Pepper)
	clear(s.cfg.GrantsKey)
}

func (s *Service) audit(event, user, remote string, err error) {
	r := audit.Record{Event: event, User: user, Remote: remote}
	if err != nil {
		r.Error = err.Error()
	}
	s.write(r)
}

func (s *Service) write(r audit.Record) {
	if s.cfg.Audit != nil {
		s.cfg.Audit.Write(r)
	}
}
