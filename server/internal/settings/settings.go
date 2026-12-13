// Package settings connects the settings changed at run time (ARCHITECTURE
// D41, D42) to what uses them: the environment gives the defaults, the
// instance keeps what an administrator saved, and every change reaches the
// rotation schedule, the sessions and strikes, and the login at once.
package settings

import (
	"sync/atomic"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/auth"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/config"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/instance"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/rotation"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/state"
)

// Defaults turns the configuration into the default settings.
func Defaults(cfg config.Config) state.Settings {
	r := cfg.Reencrypt
	return state.Settings{
		Writes: state.Tuning{CheckpointMS: cfg.Writes.Checkpoint.Milliseconds(), SoftLimitMB: cfg.Writes.SoftLimitMB,
			HardLimitMB: cfg.Writes.HardLimitMB, WriteQueue: cfg.Writes.Queue},
		Rotation: state.RotationSettings{KeyRotationHours: int64(cfg.KeyRotation / time.Hour), ReencryptAuto: r.Auto,
			IntervalSeconds: int64(r.Interval / time.Second), BudgetSeconds: int64(r.Budget / time.Second), Batch: r.Batch, Window: r.Window},
		Access: state.AccessSettings{SessionTTLSeconds: int64(cfg.SessionTTL / time.Second), StrikeLimit: cfg.StrikeLimit,
			StrikeWindowSeconds: int64(cfg.StrikeWindow / time.Second), LoginPlaintext: cfg.LoginPlaintext},
	}
}

// Rotation converts the rotation group for the schedule.
func Rotation(r state.RotationSettings) rotation.Settings {
	w, _ := rotation.ParseWindow(r.Window) // checked by config or the instance
	return rotation.Settings{MaxAge: time.Duration(r.KeyRotationHours) * time.Hour, Auto: r.ReencryptAuto,
		Interval: time.Duration(r.IntervalSeconds) * time.Second, Budget: time.Duration(r.BudgetSeconds) * time.Second,
		Batch: r.Batch, Window: w}
}

func seconds(n int64) time.Duration { return time.Duration(n) * time.Second }

// Access converts the access group for auth.
func Access(a state.AccessSettings) (ttl time.Duration, limit int, window time.Duration) {
	return seconds(a.SessionTTLSeconds), a.StrikeLimit, seconds(a.StrikeWindowSeconds)
}

// Follow applies every later change of the settings and returns the login
// switch read by the API.
func Follow(inst *instance.Instance, logins *auth.Service, rot *rotation.Service) func() bool {
	cur, _ := inst.Settings()
	var plaintext atomic.Bool
	plaintext.Store(cur.Access.LoginPlaintext)
	inst.OnChange(func(s state.Settings) {
		logins.SetLimits(Access(s.Access))
		rot.SetSettings(Rotation(s.Rotation))
		plaintext.Store(s.Access.LoginPlaintext)
	})
	return plaintext.Load
}
