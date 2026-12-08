package aeadvfs_test

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/leecorp-labs/PolyCipherLite/aeadvfs"
)

// TestKeyUsageAndRekey: after a rotation pages use both keys (rollback
// journal: old pages stay as they are); Rekey moves every page to the
// active key and returns an anchor that verifies.
func TestKeyUsageAndRekey(t *testing.T) {
	ctx := context.Background()
	name, r := newVFS(t)
	path := filepath.Join(t.TempDir(), "t.db")
	db := open(t, path, name, "DELETE")
	fill(t, db, 0, 100)
	if _, err := r.Rotate(purpose); err != nil {
		t.Fatal(err)
	}
	fill(t, db, 100, rows)
	if usage := keyUsage(t, db); usage[1] == 0 || usage[2] == 0 {
		t.Fatalf("usage after rotation = %v, want both keys", usage)
	}
	a, err := aeadvfs.Rekey(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if usage := keyUsage(t, db); usage[1] != 0 || usage[2] == 0 {
		t.Fatalf("usage after rekey = %v", usage)
	}
	if err := aeadvfs.VerifyAnchor(ctx, db, a); err != nil {
		t.Fatalf("anchor after rekey: %v", err)
	}
	if err := check(db, rows); err != nil {
		t.Fatal(err)
	}
}

func keyUsage(t *testing.T, db *sql.DB) map[uint32]int {
	t.Helper()
	usage, err := aeadvfs.KeyUsage(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	return usage
}
