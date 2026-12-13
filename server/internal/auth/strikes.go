package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/internal/serverkeys"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/audit"
)

// Access strikes (ROADMAP stage 11, ARCHITECTURE D24). A logged-in user who
// tries a table, a column or the SQL console without the role or the key
// gets a strike, audited as a security event. StrikeLimit strikes inside
// StrikeWindow block the user: every session ends (keys wiped) and logins
// are refused until an administrator unblocks. The block is a file next to
// the user keyring, so it survives restarts.

// Errors of the strikes.
var (
	ErrBlocked    = errors.New("auth: user blocked after improper access attempts")
	ErrNotBlocked = errors.New("auth: user is not blocked")
)

type strikes struct {
	mu    sync.Mutex
	users map[string]*window
}

// Strike records one improper access by user (detail: table, column or
// "sql") and reports whether it blocked the user.
func (s *Service) Strike(user, remote, detail string) bool {
	now := s.cfg.Now()
	s.strikes.mu.Lock()
	w := get(s.strikes.users, user)
	n := w.count(now, s.cfg.StrikeWindow) + 1
	limit := s.cfg.StrikeLimit
	w.events = append(w.events, now)
	s.strikes.mu.Unlock()
	s.write(audit.Record{Event: "access.strike", Severity: "security", User: user, Remote: remote, Detail: detail,
		Error: fmt.Sprintf("strike %d of %d", n, limit)})
	if limit <= 0 || n < limit {
		return false
	}
	err := s.block(user, remote, detail, now)
	ended := s.sessions.removeUser(user)
	r := audit.Record{Event: "auth.blocked", Severity: "security", User: user, Remote: remote,
		Detail: fmt.Sprintf("%d sessions ended", ended), Error: "blocked"}
	if err != nil {
		r.Error = "blocked in memory only: " + err.Error()
	}
	s.write(r)
	return true
}

// block writes the block marker of user (mode 0600) and keeps it in memory,
// so a failed write still blocks until the server restarts.
func (s *Service) block(user, remote, detail string, now time.Time) error {
	s.strikes.mu.Lock()
	s.blocked[user] = true
	delete(s.strikes.users, user)
	s.strikes.mu.Unlock()
	path, err := serverkeys.BlockFile(s.cfg.UsersDir, user)
	if err != nil {
		return err
	}
	data, err := json.Marshal(map[string]string{"time": now.UTC().Format(time.RFC3339), "remote": remote, "detail": detail})
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o600)
}

// isBlocked reports whether user is blocked (marker file or memory).
func (s *Service) isBlocked(user string) bool {
	s.strikes.mu.Lock()
	mem := s.blocked[user]
	s.strikes.mu.Unlock()
	if mem {
		return true
	}
	path, err := serverkeys.BlockFile(s.cfg.UsersDir, user)
	if err != nil {
		return false
	}
	_, err = os.Stat(path)
	return err == nil
}

// Unblock lifts the block of user and clears its strikes. channel names
// the administrative channel for the audit log.
func (s *Service) Unblock(user, channel string) (err error) {
	defer func() {
		r := audit.Record{Event: "auth.unblock", User: user, Detail: channel}
		if err != nil {
			r.Error = err.Error()
		}
		s.write(r)
	}()
	path, err := serverkeys.BlockFile(s.cfg.UsersDir, user)
	if err != nil {
		return err
	}
	s.strikes.mu.Lock()
	mem := s.blocked[user]
	delete(s.blocked, user)
	delete(s.strikes.users, user)
	s.strikes.mu.Unlock()
	err = os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		if mem {
			return nil
		}
		return ErrNotBlocked
	}
	return err
}

// EndSessions ends every session of user (its grants changed) and returns
// how many; audited with reason.
func (s *Service) EndSessions(user, reason string) int {
	n := s.sessions.removeUser(user)
	s.write(audit.Record{Event: "auth.sessions_ended", User: user, Detail: reason})
	return n
}

// Blocked reports whether user is blocked by strikes (D24).
func (s *Service) Blocked(user string) bool { return s.isBlocked(user) }

// SetLimits changes, while running, the idle lifetime of sessions (live
// ones get it at their next request) and the strikes that block a user
// (ARCHITECTURE D42). A window of 0 keeps 15 minutes.
func (s *Service) SetLimits(ttl time.Duration, strikeLimit int, strikeWindow time.Duration) {
	if strikeWindow <= 0 {
		strikeWindow = 15 * time.Minute
	}
	s.sessions.mu.Lock()
	s.sessions.ttl = ttl
	s.sessions.mu.Unlock()
	s.strikes.mu.Lock()
	s.cfg.StrikeLimit, s.cfg.StrikeWindow = strikeLimit, strikeWindow
	s.strikes.mu.Unlock()
}
