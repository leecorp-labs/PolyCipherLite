package auth

import (
	"errors"
	"strings"

	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/audit"
)

// API keys (ARCHITECTURE D47): a program sends "Authorization: Bearer
// pclk_<id>_<secret>" instead of logging in. The first request opens the key
// (its private key with the secret, then its envelope) and keeps a session
// under the token; later requests reuse it until it idles out. The key
// passes the same gates as its owner: a blocked or revoked owner, a revoked
// or expired key, or a wrong secret is refused, and failures count against
// the key in the login limits.

// IsAPIKey reports whether token is an API key token.
func IsAPIKey(token string) bool { return strings.HasPrefix(token, serverkeys.TokenPrefix) }

// KeySession returns the session of an API key token, opening it at its
// first use.
func (s *Service) KeySession(token, remote string) (sess *Session, err error) {
	now := s.cfg.Now()
	if sess, ok := s.sessions.get(token, now); ok {
		return sess, nil
	}
	id, secret, err := serverkeys.ParseToken(token)
	if err != nil {
		return nil, ErrBadLogin
	}
	defer clear(secret)
	limitKey := "apikey:" + id
	defer func() {
		if err != nil {
			s.write(audit.Record{Event: "auth.apikey", Remote: remote, Detail: id, Error: err.Error()})
		}
	}()
	if err := s.limit.admit(limitKey, remote, now); err != nil {
		return nil, err
	}
	k, err := serverkeys.ReadAPIKey(s.cfg.UsersDir, s.cfg.GrantsKey, id)
	if err != nil || !k.Valid(now) {
		s.limit.fail(limitKey, now)
		return nil, ErrBadLogin
	}
	s.access.RLock()
	defer s.access.RUnlock()
	g, err := s.keyOwner(k.Owner)
	if err != nil {
		return nil, err
	}
	keys, err := serverkeys.OpenAPIKey(s.cfg.UsersDir, s.cfg.GrantsKey, k, secret)
	if err != nil {
		s.limit.fail(limitKey, now)
		if errors.Is(err, serverkeys.ErrAPIKey) {
			return nil, ErrBadLogin
		}
		return nil, err
	}
	s.limit.succeed(limitKey)
	return s.sessions.addToken(token, &Session{User: k.Owner, Keyring: keys, Grants: s.Effective(g), APIKey: id}, now), nil
}

// keyOwner reads the grants of a key's owner, refusing a blocked or
// revoked owner: their keys stop with them.
func (s *Service) keyOwner(owner string) (serverkeys.Grants, error) {
	g, err := s.grants(owner)
	switch {
	case err != nil:
		return g, ErrBadLogin
	case g.ID != "" && s.revoked(g.ID):
		return g, ErrRevoked
	case s.isBlocked(owner):
		return g, ErrBlocked
	}
	return g, nil
}

// EndKey ends the sessions of API key id (it was revoked).
func (s *Service) EndKey(id string) { s.sessions.removeKey(id) }
