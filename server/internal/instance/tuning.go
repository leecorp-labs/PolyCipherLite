package instance

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/aeadvfs"
	"github.com/leecorp-labs/PolyCipherLite/policy"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/daywindow"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/state"
)

// Settings changed at run time (ARCHITECTURE D41, D42). They start from the
// configuration (PCLITE_*); an administrator changes them while the
// instance runs, and each group saved is kept in the reserved table
// pcl_settings of the main database (sealed and backed up with it) and wins
// over the configuration on the next start. The writes group drives the
// queue and checkpointer of every database; the other groups are applied
// by whoever registered with OnChange (the rotation schedule, sessions and
// strikes, the login).

const settingsTable = "pcl_settings"

// Names of the groups in pcl_settings.
const (
	groupWrites   = "tuning"
	groupRotation = "rotation"
	groupAccess   = "access"
)

// ErrTuning means settings out of their bounds.
var ErrTuning = errors.New("instance: settings out of bounds")

func outOfBounds(what string) error {
	return fmt.Errorf("%w: %s", ErrTuning, what)
}

// CheckTuning refuses writes settings out of their bounds.
func CheckTuning(t state.Tuning) error {
	switch {
	case t.CheckpointMS < 10 || t.CheckpointMS > 60_000:
		return outOfBounds("checkpoint every 10 ms to 60 s")
	case t.SoftLimitMB < 0 || t.HardLimitMB < 0 || t.SoftLimitMB > 1<<20 || t.HardLimitMB > 1<<20:
		return outOfBounds("WAL limits from 0 to 1048576 MB")
	case t.SoftLimitMB > 0 && t.HardLimitMB > 0 && t.HardLimitMB < t.SoftLimitMB:
		return outOfBounds("the hard limit is below the soft one")
	}
	return nil
}

// CheckRotation refuses rotation settings out of their bounds (the same as
// PCLITE_KEY_ROTATION and PCLITE_REENCRYPT_*).
func CheckRotation(r state.RotationSettings) error {
	if _, err := daywindow.Parse(r.Window); err != nil {
		return outOfBounds("re-encryption window HH:MM-HH:MM, or empty")
	}
	if r.KeyRotationHours != 0 && (r.KeyRotationHours < 1 || r.KeyRotationHours > 8760) {
		return outOfBounds("key rotation off, or 1 to 8760 hours")
	}
	return checkSchedule(r)
}

// checkSchedule checks the timing of the automatic re-encryption.
func checkSchedule(r state.RotationSettings) error {
	switch {
	case r.IntervalSeconds < 60 || r.IntervalSeconds > 86_400:
		return outOfBounds("re-encryption interval 1 minute to 24 hours")
	case r.BudgetSeconds < 1 || r.BudgetSeconds > 86_400:
		return outOfBounds("re-encryption budget 1 second to 24 hours")
	case r.Batch < 1 || r.Batch > 10_000:
		return outOfBounds("re-encryption batch 1 to 10000 rows")
	}
	return nil
}

// CheckAccess refuses access settings out of their bounds.
func CheckAccess(a state.AccessSettings) error {
	switch {
	case a.SessionTTLSeconds < 1 || a.SessionTTLSeconds > 8*3600:
		return outOfBounds("session lifetime 1 second to 8 hours")
	case a.StrikeLimit < 0 || a.StrikeLimit > 1000:
		return outOfBounds("strike limit 0 to 1000")
	case a.StrikeWindowSeconds < 1 || a.StrikeWindowSeconds > 86_400:
		return outOfBounds("strike window 1 second to 24 hours")
	}
	return nil
}

func checkChange(ch state.SettingsChange) error {
	if ch.Writes != nil {
		if err := CheckTuning(*ch.Writes); err != nil {
			return err
		}
	}
	if ch.Rotation != nil {
		if err := CheckRotation(*ch.Rotation); err != nil {
			return err
		}
	}
	if ch.Access != nil {
		return CheckAccess(*ch.Access)
	}
	return nil
}

// defaultSettings fills the writes group with the defaults of D41 when the
// configuration did not set it.
func defaultSettings(s state.Settings) state.Settings {
	if s.Writes.CheckpointMS == 0 {
		s.Writes = state.Tuning{CheckpointMS: 1000, SoftLimitMB: 64, HardLimitMB: 1024, WriteQueue: true}
	}
	return s
}

type tuningSet state.Tuning

func (t tuningSet) checkpoint() aeadvfs.CheckpointSettings {
	return aeadvfs.CheckpointSettings{Every: time.Duration(t.CheckpointMS) * time.Millisecond,
		SoftLimit: t.SoftLimitMB << 20, HardLimit: t.HardLimitMB << 20}
}

// startTuning starts the queue and the checkpointer of d.
func (d *database) startTuning(path string, t state.Tuning) error {
	d.writes = &policy.WriteQueue{}
	d.writes.SetOn(t.WriteQueue)
	cp, err := aeadvfs.StartCheckpointer(d.db, path, d.writes, tuningSet(t).checkpoint())
	if err != nil {
		return err
	}
	d.cp = cp
	return nil
}

func (d *database) applyTuning(t state.Tuning) {
	d.writes.SetOn(t.WriteQueue)
	d.cp.Set(tuningSet(t).checkpoint())
}

func ensureSettings(ctx context.Context, db *sql.DB) error {
	_, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS `+settingsTable+` (
		name TEXT PRIMARY KEY, value TEXT NOT NULL, changed_by TEXT NOT NULL, changed_at TEXT NOT NULL)`)
	return err
}

// loadSavedSettings applies the groups an administrator saved; it runs
// once the main database is open, before the others. A group that does
// not read or is out of bounds is ignored: the configuration applies.
func (i *Instance) loadSavedSettings(ctx context.Context) error {
	if err := ensureSettings(ctx, i.main.db); err != nil {
		return err
	}
	rows, err := i.main.db.QueryContext(ctx, `SELECT name, value FROM `+settingsTable)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	var ch state.SettingsChange
	for rows.Next() {
		var name, raw string
		if err := rows.Scan(&name, &raw); err != nil {
			return err
		}
		i.readGroup(name, raw, &ch)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	i.apply(ch)
	return nil
}

// readGroup decodes one saved group into ch, if it reads and is in bounds.
func (i *Instance) readGroup(name, raw string, ch *state.SettingsChange) {
	var one state.SettingsChange
	var target any
	switch name {
	case groupWrites:
		one.Writes = &state.Tuning{}
		target = one.Writes
	case groupRotation:
		one.Rotation = &state.RotationSettings{}
		target = one.Rotation
	case groupAccess:
		one.Access = &state.AccessSettings{}
		target = one.Access
	default:
		return
	}
	if json.Unmarshal([]byte(raw), target) != nil || checkChange(one) != nil {
		return
	}
	i.saved = append(i.saved, name)
	ch.Writes, ch.Rotation, ch.Access = firstSet(one.Writes, ch.Writes), firstSet(one.Rotation, ch.Rotation), firstSet(one.Access, ch.Access)
}

func firstSet[T any](a, b *T) *T {
	if a != nil {
		return a
	}
	return b
}

// apply puts the groups of ch in force (the lock is held, or the instance
// is not shared yet).
func (i *Instance) apply(ch state.SettingsChange) {
	if ch.Writes != nil {
		i.settings.Writes = *ch.Writes
		for _, d := range i.all() {
			d.applyTuning(*ch.Writes)
		}
	}
	if ch.Rotation != nil {
		i.settings.Rotation = *ch.Rotation
	}
	if ch.Access != nil {
		i.settings.Access = *ch.Access
	}
	for _, f := range i.onChange {
		f(i.settings)
	}
}

// OnChange registers f, called with the settings in force whenever they
// change.
func (i *Instance) OnChange(f func(state.Settings)) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.onChange = append(i.onChange, f)
}

// Settings returns the settings in force and the groups saved by an
// administrator.
func (i *Instance) Settings() (state.Settings, []string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	saved := []string{} // [] in JSON, never null
	for _, g := range []struct{ name, label string }{{groupWrites, "writes"}, {groupRotation, "rotation"}, {groupAccess, "access"}} {
		if slices.Contains(i.saved, g.name) {
			saved = append(saved, g.label)
		}
	}
	return i.settings, saved
}

// SetSettings checks, saves and applies the groups of ch.
func (i *Instance) SetSettings(ctx context.Context, ch state.SettingsChange, by string) error {
	if err := checkChange(ch); err != nil {
		return err
	}
	rows := map[string]any{}
	if ch.Writes != nil {
		rows[groupWrites] = ch.Writes
	}
	if ch.Rotation != nil {
		rows[groupRotation] = ch.Rotation
	}
	if ch.Access != nil {
		rows[groupAccess] = ch.Access
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if err := i.main.writes.Do(func() error { return i.saveGroups(ctx, rows, by) }); err != nil {
		return err
	}
	for name := range rows {
		if !slices.Contains(i.saved, name) {
			i.saved = append(i.saved, name)
		}
	}
	i.apply(ch)
	return nil
}

func (i *Instance) saveGroups(ctx context.Context, rows map[string]any, by string) error {
	tx, err := i.main.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	now := time.Now().UTC().Format(time.RFC3339)
	for name, v := range rows {
		raw, err := json.Marshal(v)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO `+settingsTable+` (name, value, changed_by, changed_at) VALUES (?, ?, ?, ?)
			ON CONFLICT(name) DO UPDATE SET value = excluded.value, changed_by = excluded.changed_by, changed_at = excluded.changed_at`,
			name, string(raw), by, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// WALStats tells how the WAL of each database keeps up.
func (i *Instance) WALStats() []state.WALStat {
	i.mu.Lock()
	defer i.mu.Unlock()
	var out []state.WALStat
	for _, d := range i.all() {
		s := d.cp.Stats()
		var size int64
		if info, err := os.Stat(d.path); err == nil {
			size = info.Size()
		}
		out = append(out, state.WALStat{Database: d.name, FileBytes: size, WALBytes: s.WALSize, LagFrames: s.Lag,
			Checkpoints: s.Checkpoints, Truncates: s.Truncates, Forced: s.Forced})
	}
	return out
}
