package auth

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/audit"
)

// Revocation by access id (ARCHITECTURE D29). Each user's grants carry an access
// id for this instance; Revoke appends it to <users>/revoked.list, ends the
// user's sessions, and from then on the login is refused before a session
// exists, without rotating any key. Recreating the user (new grants file)
// gives a new id. Keys still need rotating when the user may hold a copy
// outside the server (an exported keyring, direct file access).

// Errors of the revocation.
var (
	ErrRevoked    = errors.New("auth: access revoked")
	ErrNoAccessID = errors.New("auth: the grants file has no access id; recreate the user to revoke by id")
)

// Revoke revokes the access id of user. channel names the administrative
// channel for the audit log.
func (s *Service) Revoke(user, channel string) (err error) {
	var id string
	defer func() {
		r := audit.Record{Event: "auth.revoke", Severity: "security", User: user, Detail: channel + " " + id}
		if err != nil {
			r.Error = err.Error()
		}
		s.write(r)
	}()
	g, err := s.grants(user)
	if err != nil {
		return err
	}
	if id = g.ID; id == "" {
		return ErrNoAccessID
	}
	if s.revoked(id) {
		return nil
	}
	if err := appendRevoked(serverkeys.RevokedFile(s.cfg.UsersDir), id, user, s.cfg.Now()); err != nil {
		return err
	}
	s.sessions.removeUser(user)
	return nil
}

// appendRevoked adds "<id> <user> <time>" to the list and syncs it.
func appendRevoked(path, id, user string, now time.Time) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600) // #nosec G304 -- path inside the users directory
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(f, "%s %s %s\n", id, user, now.UTC().Format(time.RFC3339))
	if serr := f.Sync(); err == nil {
		err = serr
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// revoked reports whether id is in the revocation list. An unreadable list
// (other than missing) counts as revoked: fail closed.
func (s *Service) revoked(id string) bool {
	raw, err := os.ReadFile(serverkeys.RevokedFile(s.cfg.UsersDir))
	if errors.Is(err, os.ErrNotExist) {
		return false
	}
	if err != nil {
		return true
	}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		if first, _, _ := strings.Cut(sc.Text(), " "); first == id {
			return true
		}
	}
	return false
}

// Revoked reports whether the access id is revoked (D29).
func (s *Service) Revoked(id string) bool { return id != "" && s.revoked(id) }
