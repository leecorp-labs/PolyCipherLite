package aeadvfs_test

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/aeadvfs"
)

type auditLog []aeadvfs.Event

func (l *auditLog) record(e aeadvfs.Event) { *l = append(*l, e) }

func backupTo(t *testing.T, db *sql.DB, path string, opts aeadvfs.BackupOptions) aeadvfs.Anchor {
	t.Helper()
	a, err := aeadvfs.Backup(context.Background(), db, path, opts)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// copyFile copies src to a new file with the same base name and returns it.
func copyFile(t *testing.T, src string) string {
	t.Helper()
	raw, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), filepath.Base(src))
	if err := os.WriteFile(dst, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return dst
}

// TestBackupRestoreReanchors: restore and re-anchor are one operation, the
// new anchor verifies, the pre-restore anchor no longer does, and both steps
// are audited.
func TestBackupRestoreReanchors(t *testing.T) {
	name, _ := newVFS(t)
	db := open(t, filepath.Join(t.TempDir(), "t.db"), name, "WAL")
	fill(t, db, 0, rows)
	var log auditLog
	opts := aeadvfs.BackupOptions{VFS: name, Audit: log.record}
	backup := filepath.Join(t.TempDir(), "backup.db")
	backupAnchor := backupTo(t, db, backup, opts)

	exec(t, db, `DELETE FROM t WHERE id >= 50`)
	beforeRestore := anchor(t, db)

	restored, err := aeadvfs.Restore(context.Background(), db, backup, backupAnchor, opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := check(db, rows); err != nil {
		t.Fatalf("restore did not bring the backup back: %v", err)
	}
	if err := verify(db, restored); err != nil {
		t.Fatalf("returned anchor does not verify: %v", err)
	}
	if err := verify(db, beforeRestore); !errors.Is(err, aeadvfs.ErrAnchorMismatch) {
		t.Fatalf("pre-restore anchor still verifies: %v", err)
	}
	want := []aeadvfs.Event{
		{Kind: aeadvfs.EventBackup, Path: backup, Anchor: backupAnchor},
		{Kind: aeadvfs.EventRestore, Path: backup, Anchor: restored},
	}
	if len(log) != len(want) || log[0] != want[0] || log[1] != want[1] {
		t.Fatalf("audit log = %+v; want %+v", log, want)
	}
}

// TestRestoreRefusesBadBackup: a tampered backup, another valid backup than
// the one the anchor describes, or a missing file is refused; db is left
// unchanged and the failure is audited.
func TestRestoreRefusesBadBackup(t *testing.T) {
	name, _ := newVFS(t)
	db := open(t, filepath.Join(t.TempDir(), "t.db"), name, "WAL")
	opts := aeadvfs.BackupOptions{VFS: name}
	dir := t.TempDir()
	fill(t, db, 0, 50)
	first := filepath.Join(dir, "first.db")
	firstAnchor := backupTo(t, db, first, opts)
	fill(t, db, 50, rows)
	second := filepath.Join(dir, "second.db")
	backupTo(t, db, second, opts)
	exec(t, db, `DELETE FROM t WHERE id >= 100`) // current state: 100 rows

	cases := map[string]func(t *testing.T) string{
		"other valid backup": func(t *testing.T) string { return copyFile(t, second) },
		"tampered backup": func(t *testing.T) string {
			p := copyFile(t, first)
			flipByte(t, p, 4096+100)
			return p
		},
		"missing backup": func(t *testing.T) string { return filepath.Join(t.TempDir(), "none.db") },
	}
	for name, makeBackup := range cases {
		t.Run(name, func(t *testing.T) {
			var log auditLog
			path := makeBackup(t)
			_, statBefore := os.Stat(path)
			_, err := aeadvfs.Restore(context.Background(), db, path, firstAnchor,
				aeadvfs.BackupOptions{VFS: opts.VFS, Audit: log.record})
			if err == nil {
				t.Fatal("bad backup restored")
			}
			if err := check(db, 100); err != nil {
				t.Fatalf("database changed by a refused restore: %v", err)
			}
			if _, statAfter := os.Stat(path); (statBefore == nil) != (statAfter == nil) {
				t.Fatal("restore created or removed the backup file")
			}
			if len(log) != 1 || log[0].Kind != aeadvfs.EventRestore || log[0].Err == nil {
				t.Fatalf("failure not audited: %+v", log)
			}
		})
	}
}

// TestUnknownVFSRefused: a missing, mistyped or foreign VFS name is refused
// before any file is created, so nothing is ever written unencrypted.
func TestUnknownVFSRefused(t *testing.T) {
	dir := t.TempDir()
	name, _ := newVFS(t)
	db := open(t, filepath.Join(dir, "a.db"), name, "WAL")
	fill(t, db, 0, 10)
	out := filepath.Join(dir, "copy.db")
	ctx := context.Background()
	for _, bad := range []string{"", "os", "no-such-vfs"} {
		_, err1 := aeadvfs.Backup(ctx, db, out, aeadvfs.BackupOptions{VFS: bad})
		_, err2 := aeadvfs.Open(out, bad, nil)
		_, err3 := aeadvfs.Restore(ctx, db, out, aeadvfs.Anchor{}, aeadvfs.BackupOptions{VFS: bad})
		for _, err := range []error{err1, err2, err3} {
			if !errors.Is(err, aeadvfs.ErrVFS) {
				t.Errorf("VFS %q: %v", bad, err)
			}
		}
		if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("VFS %q left a file behind", bad)
		}
	}
}
