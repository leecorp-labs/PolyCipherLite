package instance_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/aeadvfs"
	"github.com/leecorp-labs/PolyCipherLite/server/internal/instance"
)

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	raw, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	write(t, to, raw)
}

// TestContinuousAnchor (ARCHITECTURE D28): every commit updates the anchor
// file; the database reopens; a copy from before the last commit, with no
// anchor call in between, is refused.
func TestContinuousAnchor(t *testing.T) {
	c := setup(t, "file:app", instance.PepperPurpose)
	c.ContinuousAnchorFile = filepath.Join(filepath.Dir(c.DBPath), "app.canchor")
	inst, log, err := open(c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "anchor.continuous_new") {
		t.Errorf("first start not audited: %s", log)
	}
	if _, err := inst.DB().Exec(`CREATE TABLE t (v TEXT)`); err != nil {
		t.Fatal(err)
	}
	_ = inst.Close()
	old := filepath.Join(t.TempDir(), "old.db")
	copyFile(t, c.DBPath, old)

	inst, _, err = open(c)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if _, err := inst.DB().Exec(`INSERT INTO t VALUES ('one more')`); err != nil {
		t.Fatal(err)
	}
	_ = inst.Close()
	if _, _, err := open(c); err != nil {
		t.Fatalf("reopen after a commit: %v", err)
	}

	copyFile(t, old, c.DBPath)
	_ = os.Remove(c.DBPath + "-wal")
	if _, _, err := open(c); !errors.Is(err, aeadvfs.ErrAnchorMismatch) {
		t.Fatalf("rolled back database accepted: %v", err)
	}
}
