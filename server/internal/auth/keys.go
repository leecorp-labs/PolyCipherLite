package auth

import (
	"errors"
	"os"
	"strings"

	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"
	"github.com/leecorp-labs/PolyCipherLite/keyring"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/audit"
)

// sessionKeys turns the opened user keyring into the session keyring
// (ARCHITECTURE D37): the user's private key opens the user's envelope.
// A keyring made before D37 holds column keys instead of a private key; it
// is migrated now, while the passphrase is at hand, and keeps its access.
// The user keyring is wiped in every case.
func (s *Service) sessionKeys(user string, r *keyring.Keyring, passphrase []byte, g *serverkeys.Grants, remote string) (*keyring.Keyring, error) {
	if !serverkeys.HasUserKey(r) {
		return s.migrate(user, r, passphrase, g, remote), nil
	}
	defer r.Wipe()
	path, err := serverkeys.EnvelopeFile(s.cfg.UsersDir, user)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path) // #nosec G304 -- name validated by serverkeys.EnvelopeFile
	if errors.Is(err, os.ErrNotExist) {
		return keyring.New(), nil // no keys given yet
	}
	if err != nil {
		return nil, err
	}
	return serverkeys.OpenEnvelope(r, s.cfg.GrantsKey, user, data)
}

// migrate rewrites a user made before D37: its column and table keys move
// to an envelope, the tables they belong to join g.Decrypt, and the keyring
// keeps only a new private key. A failed write is audited and the session
// keeps the old keys; the next login tries again.
func (s *Service) migrate(user string, r *keyring.Keyring, passphrase []byte, g *serverkeys.Grants, remote string) *keyring.Keyring {
	defer r.Wipe()
	next := *g
	next.Decrypt = mergeTables(g.Decrypt, tablesOf(r.Purposes()))
	sess, err := r.Share(serverkeys.DecryptPurposes(r, next))
	if err != nil {
		s.audit("auth.migrate", user, remote, err)
		return keyring.New()
	}
	if err := s.writeMigrated(user, r, passphrase, &next); err != nil {
		s.audit("auth.migrate", user, remote, err)
		return sess
	}
	*g = next
	s.audit("auth.migrate", user, remote, nil)
	return sess
}

func (s *Service) writeMigrated(user string, r *keyring.Keyring, passphrase []byte, g *serverkeys.Grants) error {
	var err error
	if g.PublicKey, err = serverkeys.AddUserKey(r); err != nil {
		return err
	}
	src := r
	if s.cfg.Keys != nil {
		src = s.cfg.Keys
	}
	envelope, err := serverkeys.SealEnvelope(src, s.cfg.GrantsKey, *g)
	if err != nil {
		return err
	}
	grants, err := serverkeys.SealGrants(s.cfg.GrantsKey, *g)
	if err != nil {
		return err
	}
	cost := keyring.DefaultArgon2Params
	if s.cfg.Cost != nil {
		cost = *s.cfg.Cost
	}
	own, err := r.Share([]string{serverkeys.UserKeyPurpose}, keyring.WithPepper(s.cfg.Pepper), keyring.WithArgon2Params(cost))
	if err != nil {
		return err
	}
	defer own.Wipe()
	sealed, err := own.SealWithPassphrase(passphrase)
	if err != nil {
		return err
	}
	// The keyring goes last: until it is replaced, the old one still opens
	// and the next login migrates again.
	for _, w := range []func() error{
		func() error { return serverkeys.WriteEnvelope(s.cfg.UsersDir, user, envelope) },
		func() error { return serverkeys.WriteGrants(s.cfg.UsersDir, user, grants) },
		func() error { return serverkeys.WriteKeyring(s.cfg.UsersDir, user, sealed) },
	} {
		if err := w(); err != nil {
			return err
		}
	}
	return nil
}

// tablesOf returns the decrypt entries matching purposes exactly: "<table>"
// for a table key, "<table>:<column>" for a column key.
func tablesOf(purposes []string) []string {
	var out []string
	for _, p := range purposes {
		if t, ok := strings.CutPrefix(p, "table:"); ok {
			out = append(out, t)
		} else if rest, ok := strings.CutPrefix(p, "column:"); ok {
			if i := strings.LastIndex(rest, "."); i > 0 {
				out = append(out, rest[:i]+":"+rest[i+1:])
			}
		}
	}
	return out
}

func mergeTables(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, t := range append(append([]string(nil), a...), b...) {
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}

// ChangeAccess runs fn while no login is reading grants or keys and no other
// change runs: every change of grants, envelopes or keys goes through it.
func (s *Service) ChangeAccess(fn func() error) error {
	s.access.Lock()
	defer s.access.Unlock()
	return fn()
}

// RefreshAll gives the sessions of every user in users their grants and
// the keys of purposes in src they lack, in a single pass under one lock,
// with no disk write in between (D38): after a rotation, no session may
// write with the new key while another one still lacks it.
func (s *Service) RefreshAll(users []serverkeys.Grants, src *keyring.Keyring) error {
	updates := make(map[string]refresh, len(users))
	defer func() {
		for _, up := range updates {
			up.keys.Wipe()
		}
	}()
	for _, g := range users {
		purposes := serverkeys.DecryptPurposes(src, g)
		keys, err := src.Share(purposes)
		if err != nil {
			return err
		}
		updates[g.User] = refresh{grants: g, keys: keys, purposes: purposes}
	}
	err := s.sessions.refreshAll(updates)
	for user := range updates {
		s.write(audit.Record{Event: "auth.sessions_refreshed", User: user, Error: errText(err)})
	}
	return err
}

// Refresh gives the live sessions of user new grants and the keys of src
// that the grants let the user decrypt (D37), for example after the user
// created a table or after a key rotation (D38).
func (s *Service) Refresh(user string, g serverkeys.Grants, src *keyring.Keyring) error {
	err := s.sessions.refresh(user, g, src, serverkeys.DecryptPurposes(src, g))
	s.write(audit.Record{Event: "auth.sessions_refreshed", User: user, Error: errText(err)})
	return err
}

func errText(err error) string {
	if err != nil {
		return err.Error()
	}
	return ""
}
