package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"sync"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"
	"github.com/leecorp-labs/PolyCipherLite/keyring"
)

// MaxSessionAge bounds a session regardless of activity.
const MaxSessionAge = 8 * time.Hour

// Session is a logged-in user. Its keyring lives only in memory and is
// wiped when the session ends.
type Session struct {
	User    string
	Keyring *keyring.Keyring
	Grants  serverkeys.Grants // table roles, from the authenticated grants file
	// APIKey is the id of the API key that opened the session (D47); empty
	// for a login with the passphrase.
	APIKey  string
	created time.Time
	expires time.Time
}

// Expires returns when the session ends if it stays idle.
func (s *Session) Expires() time.Time { return s.expires }

// sessions maps the SHA-256 of each token to its session: the tokens
// themselves are never stored.
type sessions struct {
	mu   sync.Mutex
	byID map[[sha256.Size]byte]*Session
	ttl  time.Duration
}

func newSessions(ttl time.Duration) *sessions {
	return &sessions{byID: map[[sha256.Size]byte]*Session{}, ttl: ttl}
}

func newToken() (string, [sha256.Size]byte, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", [sha256.Size]byte{}, err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	return token, sha256.Sum256([]byte(token)), nil
}

func (s *sessions) add(user string, r *keyring.Keyring, g serverkeys.Grants, now time.Time) (string, *Session, error) {
	token, id, err := newToken()
	if err != nil {
		return "", nil, err
	}
	s.mu.Lock()
	sess := &Session{User: user, Keyring: r, Grants: g, created: now, expires: now.Add(s.ttl)}
	s.byID[id] = sess
	s.mu.Unlock()
	return token, sess, nil
}

// get returns the live session of token and extends its idle expiry.
func (s *sessions) get(token string, now time.Time) (*Session, bool) {
	id := sha256.Sum256([]byte(token))
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.byID[id]
	if !ok {
		return nil, false
	}
	if now.After(sess.expires) || now.Sub(sess.created) >= MaxSessionAge {
		s.drop(id, sess)
		return nil, false
	}
	sess.expires = now.Add(s.ttl)
	return sess, true
}

// addToken keeps a session under a token chosen by the caller (an API key).
func (s *sessions) addToken(token string, sess *Session, now time.Time) *Session {
	id := sha256.Sum256([]byte(token))
	s.mu.Lock()
	defer s.mu.Unlock()
	sess.created, sess.expires = now, now.Add(s.ttl)
	if old, ok := s.byID[id]; ok { // two first requests at once: keep one
		sess.Keyring.Wipe()
		return old
	}
	s.byID[id] = sess
	return sess
}

// removeKey ends the sessions opened by API key id.
func (s *sessions) removeKey(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for sid, sess := range s.byID {
		if sess.APIKey == id { // the key id is public (listed in /v1/api-keys), not the secret, which is never stored
			s.drop(sid, sess)
		}
	}
}

// remove ends the session of token.
func (s *sessions) remove(token string) (*Session, bool) {
	id := sha256.Sum256([]byte(token))
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.byID[id]
	if ok {
		s.drop(id, sess)
	}
	return sess, ok
}

// removeUser ends every session of user and returns how many.
func (s *sessions) removeUser(user string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for id, sess := range s.byID {
		if sess.User == user {
			s.drop(id, sess)
			n++
		}
	}
	return n
}

// refresh gives every session of user the grants g and the keys of
// purposes in src it lacks (new purposes and newer keys), without ending it.
func (s *sessions) refresh(user string, g serverkeys.Grants, src *keyring.Keyring, purposes []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, sess := range s.byID {
		if sess.User != user {
			continue
		}
		if err := sess.Keyring.Merge(src, purposes); err != nil {
			return err
		}
		next := *sess // requests in flight keep the old grants
		next.Grants = g
		s.byID[id] = &next
	}
	return nil
}

// refresh is what refreshAll gives the sessions of one user.
type refresh struct {
	grants   serverkeys.Grants
	keys     *keyring.Keyring
	purposes []string
}

// refreshAll gives the sessions of every user in updates their grants and
// keys while holding the lock once.
func (s *sessions) refreshAll(updates map[string]refresh) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, sess := range s.byID {
		up, ok := updates[sess.User]
		if !ok {
			continue
		}
		if err := sess.Keyring.Merge(up.keys, up.purposes); err != nil {
			return err
		}
		next := *sess // requests in flight keep the old grants
		next.Grants = up.grants
		s.byID[id] = &next
	}
	return nil
}

// sweep ends every expired session and returns them.
func (s *sessions) sweep(now time.Time) []*Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	var ended []*Session
	for id, sess := range s.byID {
		if now.After(sess.expires) || now.Sub(sess.created) >= MaxSessionAge {
			s.drop(id, sess)
			ended = append(ended, sess)
		}
	}
	return ended
}

// closeAll ends every session (server shutdown).
func (s *sessions) closeAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, sess := range s.byID {
		s.drop(id, sess)
	}
}

// drop removes a session and wipes its keys; s.mu must be held.
func (s *sessions) drop(id [sha256.Size]byte, sess *Session) {
	delete(s.byID, id)
	sess.Keyring.Wipe()
}
