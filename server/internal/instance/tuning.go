package instance

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/leecorp-labs/PolyCipherLite/aeadvfs"
	"github.com/leecorp-labs/PolyCipherLite/policy"

	"github.com/leecorp-labs/PolyCipherLite/server/internal/state"
)

// Tuning of the writes (ARCHITECTURE D41): each database has a queue of
// writers and a background checkpointer. The settings start from the
// configuration (PCLITE_WAL_*, PCLITE_WRITE_QUEUE); an administrator can
// change them while the instance runs, and they are kept in the reserved
// table pcl_settings of the main database (sealed and backed up with it).

const settingsTable = "pcl_settings"

// ErrTuning means settings out of their bounds.
var ErrTuning = errors.New("instance: settings out of bounds")

// CheckTuning refuses settings out of their bounds.
func CheckTuning(t state.Tuning) error {
	switch {
	case t.CheckpointMS < 10 || t.CheckpointMS > 60_000:
		return fmt.Errorf("%w: checkpoint every 10 ms to 60 s", ErrTuning)
	case t.SoftLimitMB < 0 || t.HardLimitMB < 0 || t.SoftLimitMB > 1<<20 || t.HardLimitMB > 1<<20:
		return fmt.Errorf("%w: WAL limits from 0 to 1048576 MB", ErrTuning)
	case t.SoftLimitMB > 0 && t.HardLimitMB > 0 && t.HardLimitMB < t.SoftLimitMB:
		return fmt.Errorf("%w: the hard limit is below the soft one", ErrTuning)
	}
	return nil
}

func (t tuningSet) checkpoint() aeadvfs.CheckpointSettings {
	return aeadvfs.CheckpointSettings{Every: time.Duration(t.CheckpointMS) * time.Millisecond,
		SoftLimit: t.SoftLimitMB << 20, HardLimit: t.HardLimitMB << 20}
}

type tuningSet state.Tuning

// defaultTuning is t, or the defaults of D41 when t was not set.
func defaultTuning(t state.Tuning) state.Tuning {
	if t.CheckpointMS == 0 {
		return state.Tuning{CheckpointMS: 1000, SoftLimitMB: 64, HardLimitMB: 1024, WriteQueue: true}
	}
	return t
}

// loadSavedTuning applies the tuning an administrator saved, if any; it
// runs once the main database is open, before the others.
func (i *Instance) loadSavedTuning(ctx context.Context) error {
	saved, ok, err := savedTuning(ctx, i.main.db)
	if err != nil || !ok {
		return err
	}
	i.tuning, i.tuningSaved = saved, true
	i.main.applyTuning(saved)
	return nil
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

// savedTuning reads the tuning kept in the main database, if any.
func savedTuning(ctx context.Context, db *sql.DB) (state.Tuning, bool, error) {
	var t state.Tuning
	if err := ensureSettings(ctx, db); err != nil {
		return t, false, err
	}
	var raw string
	err := db.QueryRowContext(ctx, `SELECT value FROM `+settingsTable+` WHERE name = 'tuning'`).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return t, false, nil
	}
	if err != nil {
		return t, false, err
	}
	if err := json.Unmarshal([]byte(raw), &t); err != nil || CheckTuning(t) != nil {
		return state.Tuning{}, false, nil // unreadable: the configuration applies
	}
	return t, true, nil
}

// Tuning returns the current settings and whether they were saved by an
// administrator (else they come from the configuration).
func (i *Instance) Tuning() (state.Tuning, bool) {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.tuning, i.tuningSaved
}

// SetTuning checks, saves and applies new settings to every database.
func (i *Instance) SetTuning(ctx context.Context, t state.Tuning, by string) error {
	if err := CheckTuning(t); err != nil {
		return err
	}
	raw, err := json.Marshal(t)
	if err != nil {
		return err
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if err := i.main.writes.Do(func() error {
		_, err := i.main.db.ExecContext(ctx, `INSERT INTO `+settingsTable+` (name, value, changed_by, changed_at) VALUES ('tuning', ?, ?, ?)
			ON CONFLICT(name) DO UPDATE SET value = excluded.value, changed_by = excluded.changed_by, changed_at = excluded.changed_at`,
			string(raw), by, time.Now().UTC().Format(time.RFC3339))
		return err
	}); err != nil {
		return err
	}
	for _, d := range i.all() {
		d.applyTuning(t)
	}
	i.tuning, i.tuningSaved = t, true
	return nil
}

// WALStats tells how the WAL of each database keeps up.
func (i *Instance) WALStats() []state.WALStat {
	i.mu.Lock()
	defer i.mu.Unlock()
	var out []state.WALStat
	for _, d := range i.all() {
		s := d.cp.Stats()
		out = append(out, state.WALStat{Database: d.name, WALBytes: s.WALSize, LagFrames: s.Lag,
			Checkpoints: s.Checkpoints, Truncates: s.Truncates, Forced: s.Forced})
	}
	return out
}
